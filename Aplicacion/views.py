# Create your views here.

from functools import wraps
import logging

from django.conf import settings
from django.contrib import messages
from django.contrib.auth import authenticate, login, logout
from django.contrib.auth.decorators import login_required, permission_required
from django.contrib.auth.models import User
from django.contrib.sessions.models import Session
from django.core.exceptions import PermissionDenied, ValidationError
from django.core.paginator import Paginator
from django.core.validators import validate_ipv46_address
from django.db import DatabaseError, connection, transaction
from django.db.models import Q
from django.db.models.deletion import ProtectedError
from django.http import HttpResponse, JsonResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone
from django.utils.http import url_has_allowed_host_and_scheme
from django.views.decorators.csrf import ensure_csrf_cookie
from django.views.decorators.http import require_GET, require_POST

from .models import (
    Catastrofe,
    CentroAcopio,
    Donacion,
    LoginSecurityAudit,
    Perfil,
    Rol,
    Ubicacion,
    Usuario,
    sincronizar_usuario_con_grupo,
)
from .forms import (
    COMUNAS_POR_REGION,
    DonacionForm,
    FormCatastrofe,
    FormUbicacion,
    FormularioLoginSeguro,
    FormularioRegistroDonante,
    FormularioUsuarioPrivilegiado,
)

ROLES_PERMITIDOS = ('ADMINISTRADOR', 'COORDINADOR', 'DONANTE', 'TRANSPORTISTA')
ORDEN_ESTADOS_DONACION = {
    'REGISTRADA': 0,
    'VERIFICADA': 1,
    'EN_TRANSITO': 2,
    'ENTREGADA': 3,
}
ONE_YEAR_SECONDS = 31536000
security_logger = logging.getLogger('handred.security')


def _sanitizar_log(valor):
    if valor is None:
        return '-'
    limpio = str(valor).replace('\r', ' ').replace('\n', ' ').replace('|', '/').strip()
    return limpio[:240] if limpio else '-'


def _registrar_evento_forense(accion, request=None, actor=None, objetivo=None, detalle='', nivel='info'):
    ip = _obtener_ip_cliente(request) if request is not None else '-'
    if actor is None and request is not None:
        actor = request.user.username if getattr(request, 'user', None) and request.user.is_authenticated else 'anonimo'
    mensaje = (
        f'accion={_sanitizar_log(accion)} | '
        f'actor={_sanitizar_log(actor)} | '
        f'ip={_sanitizar_log(ip)} | '
        f'objetivo={_sanitizar_log(objetivo)} | '
        f'detalle={_sanitizar_log(detalle)}'
    )
    metodo_log = getattr(security_logger, nivel, security_logger.info)
    metodo_log(mensaje)


@require_GET
def healthcheck_view(request):
    try:
        with connection.cursor() as cursor:
            cursor.execute('SELECT 1')
            cursor.fetchone()
        return JsonResponse({
            'status': 'ok',
            'service': 'HandRed',
            'database': 'connected',
            'timestamp': timezone.now().isoformat(),
        }, status=200)
    except DatabaseError:
        return JsonResponse({
            'status': 'degraded',
            'service': 'HandRed',
            'database': 'unavailable',
            'timestamp': timezone.now().isoformat(),
        }, status=503)

def _obtener_rol_usuario(request):
    if not (request.user.is_authenticated and request.user.is_active):
        return 'VISITANTE'

    if request.user.is_superuser:
        return 'ADMINISTRADOR'
    if hasattr(request.user, 'perfil') and request.user.perfil:
        return request.user.perfil.rol
    nombres_grupos = {g.name.upper() for g in request.user.groups.all()}
    if 'ADMINISTRADOR' in nombres_grupos:
        return 'ADMINISTRADOR'
    if 'COORDINADOR' in nombres_grupos or 'GESTOR DE CENTRO' in nombres_grupos:
        return 'COORDINADOR'
    if 'TRANSPORTISTA' in nombres_grupos:
        return 'TRANSPORTISTA'
    if request.user.is_staff:
        return 'COORDINADOR'

    return 'DONANTE'

def _esta_autenticado(request):
    return bool(request.user.is_authenticated and request.user.is_active)

def _invalidar_sesiones_usuario(user_django):
    if user_django is None or not getattr(user_django, 'pk', None):
        return
    user_id_str = str(user_django.pk)
    claves_a_eliminar = []
    sesiones_vigentes = Session.objects.filter(expire_date__gte=timezone.now()).iterator()
    for sesion in sesiones_vigentes:
        datos = sesion.get_decoded()
        if str(datos.get('_auth_user_id')) == user_id_str:
            claves_a_eliminar.append(sesion.session_key)
    if claves_a_eliminar:
        Session.objects.filter(session_key__in=claves_a_eliminar).delete()

def _sincronizar_usuario_django(usuario_bd, raw_password=None):
    rol_nombre = usuario_bd.rol.nombre if usuario_bd.rol_id else 'DONANTE'
    user_django, _ = User.objects.get_or_create(
        username=usuario_bd.username,
        defaults={
            'email': usuario_bd.email,
            'first_name': usuario_bd.nombres,
            'last_name': usuario_bd.apellidos,
            'is_active': usuario_bd.activo,
            'is_staff': rol_nombre in ('ADMINISTRADOR', 'COORDINADOR'),
        }
    )
    if raw_password:
        user_django.set_password(raw_password)
        user_django.save(update_fields=['password'])

    Perfil.objects.update_or_create(
        user=user_django,
        defaults={
            'rol': rol_nombre,
            'telefono': usuario_bd.telefono,
        }
    )
    sincronizar_usuario_con_grupo(user_django, rol_nombre)
    return user_django

def _obtener_preferencias_perfil(usuario_bd=None, user_django=None):
    rol_nombre = 'DONANTE'
    notificaciones = 'true'

    if usuario_bd and usuario_bd.rol_id:
        rol_nombre = usuario_bd.rol.nombre
        perfil = Perfil.objects.filter(user__username=usuario_bd.username).first()
        if perfil:
            notificaciones = 'true' if perfil.preferencia_notificaciones else 'false'
    elif user_django:
        if user_django.is_superuser:
            rol_nombre = 'ADMINISTRADOR'
        elif hasattr(user_django, 'perfil') and user_django.perfil:
            rol_nombre = user_django.perfil.rol
            notificaciones = 'true' if user_django.perfil.preferencia_notificaciones else 'false'
        elif user_django.is_staff:
            rol_nombre = 'COORDINADOR'

    return rol_nombre, notificaciones

def _sesion_activa_requerida(view_func):
    @wraps(view_func)
    def _wrapped_view(request, *args, **kwargs):
        if not _esta_autenticado(request):
            messages.warning(
                request,
                'Acceso restringido: debes iniciar sesión para acceder a este módulo.'
            )
            return redirect(f'/login/?next={request.path}')
        return view_func(request, *args, **kwargs)
    return _wrapped_view

def _construir_contexto_comun(request, incrementar_visita=True):
    if incrementar_visita and request.method == 'GET':
        request.session['contador_visitas'] = request.session.get('contador_visitas', 0) + 1
    if 'inicio_sesion_ts' not in request.session:
        request.session['inicio_sesion_ts'] = timezone.localtime().strftime('%H:%M:%S')

    is_auth = _esta_autenticado(request)
    username = (
        request.user.username
        if request.user.is_authenticated
        else request.session.get('username', 'Anónimo')
    )
    rol_activo = _obtener_rol_usuario(request) if is_auth else 'VISITANTE'
    es_admin = is_auth and request.user.has_perm('Aplicacion.change_rol')
    es_gestor = is_auth and (
        request.user.has_perm('Aplicacion.change_catastrofe')
        or request.user.has_perm('Aplicacion.change_ubicacion')
    )
    es_logistica = is_auth and request.user.has_perm('Aplicacion.change_donacion')
    puede_eliminar_catastrofe = is_auth and request.user.has_perm('Aplicacion.delete_catastrofe')
    puede_eliminar_ubicacion = is_auth and request.user.has_perm('Aplicacion.delete_ubicacion')

    cookie_consent = request.COOKIES.get('cookie_consent', '')
    lang = request.COOKIES.get('lang', 'es-cl')
    perfil_cookie = request.COOKIES.get('perfil', request.session.get('perfil', rol_activo))
    notificaciones = request.COOKIES.get(
        'notificaciones',
        request.session.get('notificaciones_pref', 'true')
    )

    return {
        'user': username,
        'is_auth': is_auth,
        'rol_activo': rol_activo,
        'es_admin': es_admin,
        'es_gestor': es_gestor,
        'es_logistica': es_logistica,
        'puede_eliminar_catastrofe': puede_eliminar_catastrofe,
        'puede_eliminar_ubicacion': puede_eliminar_ubicacion,
        'lang': lang,
        'perfil': perfil_cookie,
        'notificaciones': notificaciones,
        'cookie_consent': cookie_consent,
        'mostrar_cookies': cookie_consent not in ('accepted', 'rejected'),
        'sesion_contador_visitas': request.session.get('contador_visitas', 1),
        'sesion_inicio_ts': request.session.get('inicio_sesion_ts', ''),
        'sesion_ultima_ubicacion': request.session.get('ultima_ubicacion'),
        'sesion_ultima_ubicacion_id': request.session.get('ultima_ubicacion_id'),
        'sesion_ultima_catastrofe': request.session.get('ultima_catastrofe'),
        'sesion_ultima_catastrofe_id': request.session.get('ultima_catastrofe_id'),
        'sesion_ultimo_filtro': request.session.get('ultimo_filtro'),
    }

def registro_view(request):
    if _esta_autenticado(request):
        return redirect('dashboard')

    form = FormularioRegistroDonante()
    if request.method == 'POST':
        form = FormularioRegistroDonante(request.POST)
        if form.is_valid():
            username = form.cleaned_data['username']
            nombres = form.cleaned_data['nombres']
            apellidos = form.cleaned_data['apellidos']
            email = form.cleaned_data['email']
            rut = form.cleaned_data.get('rut', '')
            telefono = form.cleaned_data.get('telefono', '')
            password = form.cleaned_data['password']

            try:
                with transaction.atomic():
                    user_django = User.objects.create_user(
                        username=username,
                        email=email,
                        password=password,
                        first_name=nombres,
                        last_name=apellidos,
                        is_staff=False,
                        is_superuser=False,
                    )
                    sincronizar_usuario_con_grupo(user_django, 'DONANTE')

                    Perfil.objects.create(
                        user=user_django,
                        rol='DONANTE',
                        rut=rut or None,
                        telefono=telefono or None,
                        organizacion='Donante Ciudadano',
                        preferencia_notificaciones=True,
                    )

                    rol_donante_obj, _ = Rol.objects.get_or_create(
                        nombre='DONANTE',
                        defaults={'descripcion': 'Donante / Voluntario registrado'}
                    )
                    usuario_dom = Usuario(
                        rol=rol_donante_obj,
                        username=username,
                        email=email,
                        nombres=nombres,
                        apellidos=apellidos,
                        telefono=telefono or None,
                        activo=True,
                    )
                    usuario_dom.set_password(password)
                    usuario_dom.save()

                login(request, user_django)
                _registrar_evento_forense(
                    'REGISTRO_DONANTE',
                    request=request,
                    actor=username,
                    objetivo=username,
                    detalle=f'rol=DONANTE email={email}',
                )
                # Guardar en sesión
                request.session['username'] = username
                request.session['is_auth'] = True
                request.session['perfil'] = 'DONANTE'
                request.session['notificaciones_pref'] = 'true'
                request.session['inicio_sesion_ts'] = timezone.localtime().strftime('%H:%M:%S')

                messages.success(
                    request,
                    f'¡Registro exitoso! Bienvenido(a) {nombres}, tu cuenta ha sido creada con el perfil de Donante.'
                )
                return redirect('dashboard')
            except DatabaseError:
                messages.error(request, 'Ocurrió un error al registrar tu cuenta en la base de datos.')

    data = {'form': form}
    return render(request, 'donaciones/registro.html', data)

def _obtener_ip_cliente(request):
    if request is None:
        return '127.0.0.1'
    remote_addr = (request.META.get('REMOTE_ADDR') or '').strip()
    trusted_proxies = getattr(settings, 'TRUSTED_PROXY_IPS', set())
    candidata = remote_addr
    if trusted_proxies and remote_addr in trusted_proxies:
        x_forwarded_for = request.META.get('HTTP_X_FORWARDED_FOR', '')
        if x_forwarded_for:
            candidata = x_forwarded_for.split(',')[0].strip()
    elif not candidata:
        x_forwarded_for = request.META.get('HTTP_X_FORWARDED_FOR', '')
        if x_forwarded_for:
            candidata = x_forwarded_for.split(',')[0].strip()

    try:
        validate_ipv46_address(candidata)
        return candidata
    except ValidationError:
        return '127.0.0.1'

def _obtener_o_crear_auditoria_login(username, ip_address=None):
    user_django = User.objects.filter(username__iexact=username).first()
    if user_django is None:
        try:
            usuario_bd = Usuario.objects.select_related('rol').filter(username__iexact=username).first()
            if usuario_bd is not None:
                user_django = _sincronizar_usuario_django(usuario_bd)
        except DatabaseError:
            user_django = None

    canon_username = user_django.username if user_django else username
    audit = LoginSecurityAudit.objects.filter(username__iexact=canon_username).first()

    if audit is None and user_django is not None:
        audit = LoginSecurityAudit.objects.filter(user=user_django).first()

    if audit is None:
        audit = LoginSecurityAudit.objects.create(
            user=user_django,
            username=canon_username,
            ip_address=ip_address,
        )
    elif user_django is not None and audit.user_id != user_django.id:
        audit.user = user_django
        audit.username = user_django.username
        audit.save(update_fields=['user', 'username'])

    if user_django is not None and hasattr(user_django, 'perfil') and user_django.perfil:
        p = user_django.perfil
        modificado = False
        if p.intentos_fallidos > audit.intentos_fallidos:
            audit.intentos_fallidos = p.intentos_fallidos
            modificado = True
        if p.ultimo_intento_fallido and not audit.ultimo_fallo:
            audit.ultimo_fallo = p.ultimo_intento_fallido
            modificado = True
        if p.bloqueado_hasta and (not audit.bloqueado_hasta or p.bloqueado_hasta > audit.bloqueado_hasta):
            audit.bloqueado_hasta = p.bloqueado_hasta
            modificado = True
        if p.is_banned and not audit.is_banned:
            audit.is_banned = True
            audit.estado_bloqueo = 'PERMANENTE'
            modificado = True
        if modificado:
            audit.save()

    return audit, user_django

def _ejecutar_desbloqueo_usuario(user_django=None, audit=None):
    username_objetivo = None

    if audit is not None:
        username_objetivo = audit.username
        if user_django is None and audit.user_id:
            user_django = audit.user
        audit.restablecer()

    if user_django is not None:
        username_objetivo = user_django.username
        if not user_django.is_active:
            user_django.is_active = True
            user_django.save(update_fields=['is_active'])

        if hasattr(user_django, 'perfil') and user_django.perfil:
            user_django.perfil.intentos_fallidos = 0
            user_django.perfil.ultimo_intento_fallido = None
            user_django.perfil.bloqueado_hasta = None
            user_django.perfil.is_banned = False
            user_django.perfil.save(update_fields=[
                'intentos_fallidos',
                'ultimo_intento_fallido',
                'bloqueado_hasta',
                'is_banned',
                'fecha_actualizacion',
            ])

        audit_vinculado = LoginSecurityAudit.objects.filter(
            Q(user=user_django) | Q(username__iexact=user_django.username)
        ).first()
        if audit_vinculado and (audit is None or audit_vinculado.id != audit.id):
            audit_vinculado.restablecer()

    if username_objetivo:
        Usuario.objects.filter(username__iexact=username_objetivo).update(activo=True)

    return username_objetivo

def login_view(request):
    if _esta_autenticado(request):
        return redirect('dashboard')

    form = FormularioLoginSeguro()
    if request.method == 'POST':
        form = FormularioLoginSeguro(request.POST)
        form.is_valid()
        next_url = request.POST.get('next') or request.GET.get('next')
        ip_cliente = _obtener_ip_cliente(request)
        ahora = timezone.now()

        if 'username' in form.errors or 'username' not in form.cleaned_data:
            if not request.POST.get('username', '').strip():
                messages.error(request, 'Debes ingresar tu nombre de usuario.')
            else:
                messages.error(request, form.errors['username'][0])
            data = {'form': form}
            return render(request, 'donaciones/login.html', data)

        usuario = form.cleaned_data['username']
        clave = form.cleaned_data.get('password', '') if 'password' not in form.errors else ''
        audit, user_django = _obtener_o_crear_auditoria_login(usuario, ip_address=ip_cliente)

        es_permaban = (
            audit.is_banned
            or audit.estado_bloqueo == 'PERMANENTE'
            or (user_django and hasattr(user_django, 'perfil') and user_django.perfil.is_banned)
            or (user_django and not user_django.is_active and audit.intentos_fallidos >= 12)
        )
        if es_permaban:
            _invalidar_sesiones_usuario(user_django or audit.user)
            data = {
                'form': form,
                'username': usuario,
                'audit': audit,
                'bloqueado_permanente': True,
                'intentos_fallidos': max(audit.intentos_fallidos, 12),
            }
            return render(request, 'donaciones/login.html', data)

        if audit.esta_bloqueado_temporalmente(ahora=ahora):
            data = {
                'form': form,
                'username': usuario,
                'audit': audit,
                'bloqueado_temporal': True,
                'segundos_restantes': audit.segundos_restantes(ahora=ahora),
                'tiempo_restante_legible': audit.tiempo_restante_legible(ahora=ahora),
                'intentos_fallidos': audit.intentos_fallidos,
            }
            return render(request, 'donaciones/login.html', data)

        autenticado = False
        rol_perfil = 'DONANTE'
        notificaciones_pref = 'true'

        if 'password' not in form.errors and clave:
            username_auth = user_django.username if user_django else usuario
            user_autenticado = authenticate(request, username=username_auth, password=clave)

            if user_autenticado is not None and user_autenticado.is_active:
                user_django = user_autenticado
                autenticado = True
                rol_perfil, notificaciones_pref = _obtener_preferencias_perfil(user_django=user_django)
            else:
                try:
                    usuario_bd = Usuario.objects.select_related('rol').filter(
                        username__iexact=usuario,
                        activo=True
                    ).first()
                except DatabaseError:
                    usuario_bd = None

                if usuario_bd is not None and usuario_bd.verificar_password(clave):
                    if usuario_bd.rol.nombre in ROLES_PERMITIDOS:
                        user_django = _sincronizar_usuario_django(usuario_bd, raw_password=clave)
                        if user_django.is_active:
                            autenticado = True
                            rol_perfil, notificaciones_pref = _obtener_preferencias_perfil(
                                usuario_bd=usuario_bd,
                                user_django=user_django
                            )

        if autenticado and user_django is not None:
            # Sincronizar grupo y permisos para cuentas previas sin grupo asignado
            sincronizar_usuario_con_grupo(user_django, rol_perfil)
            audit.user = user_django
            audit.restablecer()

            login(request, user_django)
            # Guardar en sesión
            request.session['username'] = user_django.username
            request.session['is_auth'] = True
            request.session['perfil'] = rol_perfil
            request.session['notificaciones_pref'] = notificaciones_pref
            request.session['inicio_sesion_ts'] = timezone.localtime().strftime('%H:%M:%S')
            request.session['contador_visitas'] = request.session.get('contador_visitas', 0) + 1

            cookie_consent = request.COOKIES.get('cookie_consent')
            request.session['mostrar_cookies'] = (cookie_consent not in ('accepted', 'rejected'))

            messages.success(
                request,
                f'¡Bienvenido(a), {user_django.username}! Has iniciado sesión con el rol {rol_perfil}.'
            )
            _registrar_evento_forense(
                'LOGIN_EXITOSO',
                request=request,
                actor=user_django.username,
                objetivo=user_django.username,
                detalle=f'rol={rol_perfil}',
            )

            if next_url and url_has_allowed_host_and_scheme(
                next_url,
                allowed_hosts={request.get_host()},
                require_https=request.is_secure(),
            ):
                response = redirect(next_url)
            else:
                response = redirect('dashboard')

            es_segura = request.is_secure()
            if cookie_consent == 'accepted':
                response.set_cookie('lang', 'es-cl', max_age=3600, path='/', samesite='Lax', secure=es_segura)
                response.set_cookie('perfil', rol_perfil, max_age=3600, path='/', samesite='Lax', secure=es_segura)
                response.set_cookie('notificaciones', notificaciones_pref, max_age=3600, path='/', samesite='Lax', secure=es_segura)
            else:
                response.delete_cookie('lang', path='/')
                response.delete_cookie('perfil', path='/')
                response.delete_cookie('notificaciones', path='/')
                response.delete_cookie('handred_analytics', path='/')

            return response

        fallos = audit.registrar_intento_fallido(ip_address=ip_cliente, ahora=ahora)

        if audit.is_banned or audit.estado_bloqueo == 'PERMANENTE':
            _invalidar_sesiones_usuario(user_django or audit.user)
            _registrar_evento_forense(
                'BLOQUEO_PERMANENTE_LOGIN',
                request=request,
                actor=usuario,
                objetivo=usuario,
                detalle=f'intentos_fallidos={fallos}',
                nivel='warning',
            )
            data = {
                'form': form,
                'username': usuario,
                'audit': audit,
                'bloqueado_permanente': True,
                'intentos_fallidos': fallos,
            }
            return render(request, 'donaciones/login.html', data)
        if audit.esta_bloqueado_temporalmente(ahora=ahora):
            evento_bloqueo = (
                'ESCUDO_ANTI_DOS_SUPERADMIN'
                if fallos >= 12
                else 'BLOQUEO_TEMPORAL_LOGIN'
            )
            _registrar_evento_forense(
                evento_bloqueo,
                request=request,
                actor=usuario,
                objetivo=usuario,
                detalle=f'intentos_fallidos={fallos} estado={audit.estado_bloqueo}',
                nivel='warning',
            )
            data = {
                'form': form,
                'username': usuario,
                'audit': audit,
                'bloqueado_temporal': True,
                'segundos_restantes': audit.segundos_restantes(ahora=ahora),
                'tiempo_restante_legible': audit.tiempo_restante_legible(ahora=ahora),
                'intentos_fallidos': fallos,
            }
            return render(request, 'donaciones/login.html', data)

        _registrar_evento_forense(
            'LOGIN_FALLIDO',
            request=request,
            actor=usuario,
            objetivo=usuario,
            detalle=f'intentos_fallidos={fallos}',
            nivel='warning',
        )

        restantes_escalon = 3 - (fallos % 3)
        messages.error(
            request,
            f'Nombre de usuario o contraseña incorrectos (Intento fallido #{fallos} de 12). '
            f'Te queda(n) {restantes_escalon} intento(s) antes del próximo bloqueo de seguridad.'
        )
        data = {
            'form': form,
            'username': usuario,
            'audit': audit,
            'intentos_fallidos': fallos,
        }
        return render(request, 'donaciones/login.html', data)

    data = {'form': form}
    return render(request, 'donaciones/login.html', data)

@require_POST
def logout_view(request):
    nombre_previo = (
        request.user.username
        if request.user.is_authenticated
        else request.session.get('username', 'Usuario')
    )
    if request.user.is_authenticated:
        logout(request)

    request.session.flush()
    _registrar_evento_forense(
        'LOGOUT',
        request=request,
        actor=nombre_previo,
        objetivo=nombre_previo,
        detalle='sesion_destruida=True',
    )

    messages.info(
        request,
        f'Sesión finalizada correctamente ({nombre_previo}). La sesión del servidor fue destruida.'
    )

    response = redirect('login')
    response.delete_cookie('lang', path='/')
    response.delete_cookie('perfil', path='/')
    response.delete_cookie('notificaciones', path='/')
    response.delete_cookie('handred_analytics', path='/')
    return response

@login_required(login_url='login')
@_sesion_activa_requerida
@permission_required('Aplicacion.change_rol', raise_exception=True)
def gestionar_usuarios_roles(request):
    data = _construir_contexto_comun(request, incrementar_visita=False)
    form = FormularioUsuarioPrivilegiado()

    if request.method == 'POST':
        form = FormularioUsuarioPrivilegiado(request.POST)
        if form.is_valid():
            username = form.cleaned_data['username'].strip()
            nombres = form.cleaned_data['nombres'].strip()
            apellidos = form.cleaned_data['apellidos'].strip()
            email = form.cleaned_data['email'].strip().lower()
            telefono = form.cleaned_data.get('telefono', '').strip() or None
            rol_asignado = form.cleaned_data['rol']
            organizacion = form.cleaned_data.get('organizacion', '').strip() or 'Red Operativa HandRed'
            password = form.cleaned_data['password']

            try:
                es_super = (rol_asignado == 'ADMINISTRADOR')
                es_staff = rol_asignado in ('ADMINISTRADOR', 'COORDINADOR')

                with transaction.atomic():
                    u_django, _ = User.objects.update_or_create(
                        username=username,
                        defaults={
                            'email': email,
                            'first_name': nombres,
                            'last_name': apellidos,
                            'is_staff': es_staff,
                            'is_superuser': es_super,
                            'is_active': True,
                        }
                    )
                    u_django.set_password(password)
                    u_django.save()

                    sincronizar_usuario_con_grupo(u_django, rol_asignado)

                    defaults_perfil = {
                        'rol': rol_asignado,
                        'organizacion': organizacion,
                        'preferencia_notificaciones': True,
                    }
                    if telefono:
                        defaults_perfil['telefono'] = telefono
                    Perfil.objects.update_or_create(
                        user=u_django,
                        defaults=defaults_perfil
                    )

                    rol_dom, _ = Rol.objects.get_or_create(nombre=rol_asignado)
                    defaults_dom = {
                        'rol': rol_dom,
                        'email': email,
                        'nombres': nombres,
                        'apellidos': apellidos,
                        'activo': True,
                    }
                    if telefono:
                        defaults_dom['telefono'] = telefono
                    u_dom, _ = Usuario.objects.update_or_create(
                        username=username,
                        defaults=defaults_dom
                    )
                    u_dom.set_password(password)
                    u_dom.save()

                messages.success(
                    request,
                    f'Usuario "{username}" creado/actualizado exitosamente con el rol privilegiado {rol_asignado}.'
                )
                _registrar_evento_forense(
                    'GESTION_USUARIO_PRIVILEGIADO',
                    request=request,
                    objetivo=username,
                    detalle=f'rol_asignado={rol_asignado} org={organizacion}',
                )
                return redirect('gestionar_usuarios_roles')
            except DatabaseError:
                messages.error(request, 'Error al guardar el usuario privilegiado en la base de datos.')

    perfiles_sistema = Perfil.objects.select_related('user').all().order_by('rol', 'user__username')
    data.update({
        'form': form,
        'perfiles_sistema': perfiles_sistema,
    })
    return render(request, 'donaciones/gestion_usuarios.html', data)

@login_required(login_url='login')
@_sesion_activa_requerida
@permission_required('Aplicacion.change_rol', raise_exception=True)
@require_POST
def cambiar_rol_usuario(request, user_id):
    user_obj = get_object_or_404(User, id=user_id)
    nuevo_rol = request.POST.get('rol', '').strip().upper()
    if nuevo_rol not in ROLES_PERMITIDOS:
        messages.error(request, 'El rol seleccionado no es válido.')
        return redirect('gestionar_usuarios_roles')

    try:
        with transaction.atomic():
            es_super = (nuevo_rol == 'ADMINISTRADOR')
            es_staff = nuevo_rol in ('ADMINISTRADOR', 'COORDINADOR')
            user_obj.is_staff = es_staff
            user_obj.is_superuser = es_super
            user_obj.save(update_fields=['is_staff', 'is_superuser'])

            perfil, _ = Perfil.objects.get_or_create(user=user_obj)
            perfil.rol = nuevo_rol
            perfil.save(update_fields=['rol', 'fecha_actualizacion'])

            rol_dom, _ = Rol.objects.get_or_create(nombre=nuevo_rol)
            Usuario.objects.filter(username__iexact=user_obj.username).update(rol=rol_dom)
            sincronizar_usuario_con_grupo(user_obj, nuevo_rol)

        messages.success(
            request,
            f'El rol del usuario "{user_obj.username}" fue actualizado a {nuevo_rol}.'
        )
        _registrar_evento_forense(
            'CAMBIO_ROL_USUARIO',
            request=request,
            objetivo=user_obj.username,
            detalle=f'nuevo_rol={nuevo_rol}',
        )
    except DatabaseError:
        messages.error(request, 'Error de base de datos al actualizar el rol del usuario.')

    return redirect('gestionar_usuarios_roles')

def _sincronizar_usuarios_bloqueados_con_auditoria():
    ahora = timezone.now()
    perfiles_con_incidencia = Perfil.objects.select_related('user').filter(
        Q(is_banned=True)
        | Q(user__is_active=False)
        | Q(bloqueado_hasta__gt=ahora)
        | Q(intentos_fallidos__gt=0)
    )
    for p in perfiles_con_incidencia:
        audit, _ = LoginSecurityAudit.objects.get_or_create(
            username=p.user.username,
            defaults={
                'user': p.user,
                'ip_address': p.ip_ultimo_intento,
                'intentos_fallidos': max(p.intentos_fallidos, 12 if (p.is_banned or not p.user.is_active) else 0),
                'ultimo_fallo': p.ultimo_intento_fallido or ahora,
                'bloqueado_hasta': p.bloqueado_hasta,
                'is_banned': p.is_banned or not p.user.is_active,
                'estado_bloqueo': 'PERMANENTE' if (p.is_banned or not p.user.is_active) else 'NORMAL',
            }
        )
        modificado = False
        if audit.user_id != p.user_id:
            audit.user = p.user
            modificado = True
        if (p.is_banned or not p.user.is_active) and not audit.is_banned:
            audit.is_banned = True
            audit.estado_bloqueo = 'PERMANENTE'
            if audit.intentos_fallidos < 12:
                audit.intentos_fallidos = 12
            modificado = True
        if p.bloqueado_hasta and p.bloqueado_hasta > ahora and (not audit.bloqueado_hasta or p.bloqueado_hasta > audit.bloqueado_hasta):
            audit.bloqueado_hasta = p.bloqueado_hasta
            modificado = True
        if p.intentos_fallidos > audit.intentos_fallidos:
            audit.intentos_fallidos = p.intentos_fallidos
            modificado = True
        if modificado:
            audit.save()

@login_required(login_url='login')
@_sesion_activa_requerida
@permission_required('Aplicacion.view_loginsecurityaudit', raise_exception=True)
def panel_desbloqueo_view(request):
    data = _construir_contexto_comun(request, incrementar_visita=False)

    if request.method == 'POST':
        if not request.user.has_perm('Aplicacion.change_loginsecurityaudit'):
            raise PermissionDenied
        user_id = request.POST.get('user_id')
        audit_id = request.POST.get('audit_id')
        username_post = request.POST.get('username', '').strip()

        user_obj = User.objects.filter(id=user_id).first() if user_id and str(user_id).isdigit() else None
        audit_obj = LoginSecurityAudit.objects.filter(id=audit_id).first() if audit_id and str(audit_id).isdigit() else None

        if user_obj is None and username_post:
            user_obj = User.objects.filter(username__iexact=username_post).first()
        if audit_obj is None and username_post:
            audit_obj = LoginSecurityAudit.objects.filter(username__iexact=username_post).first()

        if user_obj is not None or audit_obj is not None:
            nombre_desbloqueado = _ejecutar_desbloqueo_usuario(user_django=user_obj, audit=audit_obj)
            _registrar_evento_forense(
                'DESBLOQUEO_CUENTA',
                request=request,
                objetivo=nombre_desbloqueado,
                detalle='origen=panel_desbloqueo',
            )
            messages.success(
                request,
                f'Usuario "{nombre_desbloqueado}" desbloqueado y restablecido exitosamente. '
                f'Contador de fallos reiniciado a 0, penalización eliminada y cuenta reactivada (is_active=True).'
            )
            return redirect('panel_desbloqueo')
        else:
            messages.error(request, 'No se encontró el registro de usuario o auditoría solicitado.')

    _sincronizar_usuarios_bloqueados_con_auditoria()
    ahora = timezone.now()

    auditorias_qs = LoginSecurityAudit.objects.select_related('user', 'user__perfil').all().order_by('-ultimo_fallo', '-intentos_fallidos')

    usuarios_bloqueados = []
    usuarios_en_observacion = []
    total_temporales = 0
    total_permanentes = 0

    for item in auditorias_qs:
        user_ref = item.user
        correo = user_ref.email if user_ref and user_ref.email else 'Sin correo registrado'
        if user_ref and hasattr(user_ref, 'perfil') and user_ref.perfil:
            rol_display = user_ref.perfil.get_rol_display()
            rol_codigo = user_ref.perfil.rol
        elif user_ref and user_ref.is_superuser:
            rol_display = 'Administrador / Superadmin'
            rol_codigo = 'ADMINISTRADOR'
        else:
            rol_display = 'Donante / Voluntario'
            rol_codigo = 'DONANTE'

        es_permanente = bool(
            item.is_banned
            or item.estado_bloqueo == 'PERMANENTE'
            or (user_ref and not user_ref.is_active)
        )
        es_temporal = item.esta_bloqueado_temporalmente(ahora=ahora)

        if es_permanente:
            estado_texto = 'Baneado Permanentemente'
            tipo_sancion = 'PERMANENTE'
            total_permanentes += 1
        elif es_temporal:
            estado_texto = f'Bloqueado temporalmente: restan {item.tiempo_restante_legible(ahora=ahora)}'
            tipo_sancion = 'TEMPORAL'
            total_temporales += 1
        elif item.intentos_fallidos > 0:
            estado_texto = f'Castigo temporal expirado ({item.intentos_fallidos} fallo(s) registrado(s))'
            tipo_sancion = 'OBSERVACION'
        else:
            continue

        registro_info = {
            'audit_id': item.id,
            'user_id': user_ref.id if user_ref else None,
            'username': item.username,
            'nombre_completo': f'{user_ref.first_name} {user_ref.last_name}'.strip() if user_ref else item.username,
            'email': correo,
            'rol_display': rol_display,
            'rol_codigo': rol_codigo,
            'intentos_fallidos': item.intentos_fallidos,
            'ultimo_fallo': item.ultimo_fallo,
            'bloqueado_hasta': item.bloqueado_hasta,
            'ip_address': item.ip_address or '127.0.0.1',
            'estado_actual': estado_texto,
            'tipo_sancion': tipo_sancion,
            'es_permanente': es_permanente,
            'es_temporal': es_temporal,
            'segundos_restantes': item.segundos_restantes(ahora=ahora),
            'is_active': user_ref.is_active if user_ref else False,
        }

        if es_permanente or es_temporal:
            usuarios_bloqueados.append(registro_info)
        else:
            usuarios_en_observacion.append(registro_info)

    data.update({
        'usuarios_bloqueados': usuarios_bloqueados,
        'usuarios_en_observacion': usuarios_en_observacion,
        'total_bloqueados': len(usuarios_bloqueados),
        'total_temporales': total_temporales,
        'total_permanentes': total_permanentes,
        'total_observacion': len(usuarios_en_observacion),
    })
    return render(request, 'donaciones/panel_desbloqueo.html', data)

@login_required(login_url='login')
@_sesion_activa_requerida
@permission_required('Aplicacion.change_loginsecurityaudit', raise_exception=True)
@require_POST
def desbloquear_usuario_view(request, user_id):
    user_obj = get_object_or_404(User, id=user_id)
    audit_obj = LoginSecurityAudit.objects.filter(
        Q(user=user_obj) | Q(username__iexact=user_obj.username)
    ).first()
    _ejecutar_desbloqueo_usuario(user_django=user_obj, audit=audit_obj)
    _registrar_evento_forense(
        'DESBLOQUEO_CUENTA',
        request=request,
        objetivo=user_obj.username,
        detalle='origen=desbloquear_usuario_view',
    )
    messages.success(
        request,
        f'El usuario "{user_obj.username}" ha sido desbloqueado y restablecido exitosamente '
        f'(0 intentos fallidos, cuenta reactivada).'
    )
    return redirect('panel_desbloqueo')

@login_required(login_url='login')
@_sesion_activa_requerida
@permission_required('Aplicacion.change_loginsecurityaudit', raise_exception=True)
@require_POST
def desbloquear_auditoria_view(request, audit_id):
    audit_obj = get_object_or_404(LoginSecurityAudit, id=audit_id)
    nombre = _ejecutar_desbloqueo_usuario(user_django=audit_obj.user, audit=audit_obj)
    _registrar_evento_forense(
        'DESBLOQUEO_CUENTA',
        request=request,
        objetivo=nombre,
        detalle='origen=desbloquear_auditoria_view',
    )
    messages.success(
        request,
        f'El usuario "{nombre}" ha sido desbloqueado y restablecido exitosamente '
        f'(0 intentos fallidos, cuenta reactivada).'
    )
    return redirect('panel_desbloqueo')

@login_required(login_url='login')
@_sesion_activa_requerida
@permission_required('Aplicacion.change_donacion', raise_exception=True)
def panel_logistica(request):
    data = _construir_contexto_comun(request)
    estado_filtro = request.GET.get('estado', '').strip().upper()

    donaciones_qs = Donacion.objects.select_related('catastrofe', 'catastrofe__ubicacion_territorial').all()
    if estado_filtro in dict(Donacion.ESTADO_DONACION):
        donaciones_qs = donaciones_qs.filter(estado=estado_filtro)

    centros_operativos = CentroAcopio.objects.select_related('ubicacion', 'coordinador').filter(estado='OPERATIVO')

    data.update({
        'donaciones_logistica': donaciones_qs,
        'centros_operativos': centros_operativos,
        'estado_filtro': estado_filtro,
        'estados_choices': Donacion.ESTADO_DONACION,
    })
    return render(request, 'donaciones/logistica.html', data)

@login_required(login_url='login')
@_sesion_activa_requerida
@permission_required('Aplicacion.change_donacion', raise_exception=True)
@require_POST
def actualizar_estado_donacion(request, donacion_id):
    donacion = get_object_or_404(Donacion, id=donacion_id)
    nuevo_estado = request.POST.get('estado', '').strip().upper()
    estados_validos = dict(Donacion.ESTADO_DONACION)
    if nuevo_estado not in ORDEN_ESTADOS_DONACION or nuevo_estado not in estados_validos:
        messages.error(request, 'El estado de traslado seleccionado no es válido.')
    elif ORDEN_ESTADOS_DONACION[nuevo_estado] < ORDEN_ESTADOS_DONACION.get(donacion.estado, 0):
        messages.error(
            request,
            f'Transición no permitida: la donación #{donacion.id:03d} no puede retroceder '
            f'de "{estados_validos.get(donacion.estado, donacion.estado)}" a "{estados_validos[nuevo_estado]}".'
        )
    else:
        estado_previo = donacion.estado
        donacion.estado = nuevo_estado
        donacion.save(update_fields=['estado'])
        _registrar_evento_forense(
            'DONACION_ESTADO_LOGISTICO',
            request=request,
            objetivo=f'donacion#{donacion.id:03d}',
            detalle=f'{estado_previo}->{nuevo_estado}',
        )
        messages.success(
            request,
            f'Estado de despacho de la donación #{donacion.id:03d} ({donacion.detalle_o_monto}) '
            f'actualizado a "{estados_validos[nuevo_estado]}".'
        )
    return redirect('panel_logistica')

def _renderizar_portada_catastrofes(request, solo_autenticados=False):
    if solo_autenticados and not _esta_autenticado(request):
        messages.warning(request, 'Por favor, inicia sesión para acceder a tu panel operativo.')
        return redirect('login')

    data = _construir_contexto_comun(request)
    tipo_filtro = request.GET.get('tipo', '').strip().upper()
    busqueda = request.GET.get('q', '').strip()

    catastrofes = Catastrofe.objects.select_related('ubicacion_territorial').all().order_by('-fecha_ocurrencia', '-id')

    if tipo_filtro in dict(Catastrofe.TIPO_CHOICES):
        catastrofes = catastrofes.filter(tipo=tipo_filtro)
        request.session['ultimo_filtro'] = f'Tipo: {dict(Catastrofe.TIPO_CHOICES)[tipo_filtro]}'
        data['sesion_ultimo_filtro'] = request.session['ultimo_filtro']

    if busqueda:
        catastrofes = catastrofes.filter(
            Q(titulo__icontains=busqueda)
            | Q(ubicacion__icontains=busqueda)
            | Q(descripcion__icontains=busqueda)
        )
        request.session['ultimo_filtro'] = f'Búsqueda: {busqueda}'
        data['sesion_ultimo_filtro'] = request.session['ultimo_filtro']

    total_activas = Catastrofe.objects.filter(activa=True).count()

    data.update({
        'catastrofes': catastrofes,
        'total_activas': total_activas,
        'tipo_filtro': tipo_filtro,
        'busqueda': busqueda,
    })
    response = render(request, 'donaciones/home.html', data)

    if data['cookie_consent'] == 'accepted' and 'lang' not in request.COOKIES:
        response.set_cookie('lang', 'es-cl', max_age=3600, path='/', samesite='Lax', secure=request.is_secure())

    return response

@login_required(login_url='login')
@_sesion_activa_requerida
@ensure_csrf_cookie
def dashboard(request):
    return _renderizar_portada_catastrofes(request, solo_autenticados=True)

def configurar_cookies_perfil(request):
    lang_actual = request.COOKIES.get('lang', 'es-cl')
    perfil_actual = request.COOKIES.get('perfil', request.session.get('perfil', _obtener_rol_usuario(request)))
    notif_sesion = request.session.get('notificaciones_pref', 'true')

    nuevo_lang = request.POST.get('lang', request.GET.get('lang', 'es-cl'))
    nuevo_perfil = request.POST.get('perfil', request.GET.get('perfil', perfil_actual))
    if nuevo_perfil not in ROLES_PERMITIDOS:
        nuevo_perfil = 'DONANTE'
    notificaciones = request.POST.get('notificaciones', request.GET.get('notificaciones', notif_sesion))

    consent = request.POST.get('consent', request.GET.get('consent', 'accepted')).strip().lower()
    if consent not in ('accepted', 'rejected'):
        consent = 'accepted'

    pref_enabled = request.POST.get('preferences', request.GET.get('preferences', 'true')).strip().lower() == 'true'
    analytics_enabled = request.POST.get('analytics', request.GET.get('analytics', 'true')).strip().lower() == 'true'

    if consent == 'rejected' or (not pref_enabled and not analytics_enabled):
        consent_final = 'rejected'
        pref_final = False
        analytics_final = False
    else:
        consent_final = 'accepted'
        pref_final = pref_enabled
        analytics_final = analytics_enabled

    request.session['mostrar_cookies'] = False
    request.session['cookie_pref_enabled'] = pref_final
    request.session['cookie_analytics_enabled'] = analytics_final

    es_ajax = request.headers.get('X-Requested-With') == 'XMLHttpRequest'
    if es_ajax:
        response = JsonResponse({
            'status': 'ok',
            'cookie_consent': consent_final,
            'preferences': pref_final,
            'analytics': analytics_final,
        })
    elif request.headers.get('Accept', '').find('text/html') != -1:
        response = redirect('dashboard' if _esta_autenticado(request) else 'home')
    else:
        username_sesion = request.session.get('username', 'Anónimo')
        response = HttpResponse(
            f'Preferencias actualizadas para {username_sesion} (idioma previo: {lang_actual})'
        )

    es_segura = request.is_secure()
    response.set_cookie('cookie_consent', consent_final, max_age=ONE_YEAR_SECONDS, path='/', samesite='Lax', secure=es_segura)
    response.set_cookie(
        'cookie_pref_enabled',
        'true' if pref_final else 'false',
        max_age=ONE_YEAR_SECONDS,
        path='/',
        samesite='Lax',
        secure=es_segura,
    )
    response.set_cookie(
        'cookie_analytics_enabled',
        'true' if analytics_final else 'false',
        max_age=ONE_YEAR_SECONDS,
        path='/',
        samesite='Lax',
        secure=es_segura,
    )

    if pref_final:
        response.set_cookie('lang', nuevo_lang, max_age=3600, path='/', samesite='Lax', secure=es_segura)
        response.set_cookie('perfil', nuevo_perfil, max_age=3600, path='/', samesite='Lax', secure=es_segura)
        response.set_cookie('notificaciones', notificaciones, max_age=3600, path='/', samesite='Lax', secure=es_segura)
    else:
        response.delete_cookie('lang', path='/')
        response.delete_cookie('perfil', path='/')
        response.delete_cookie('notificaciones', path='/')

    if analytics_final:
        response.set_cookie('handred_analytics', 'enabled', max_age=3600, path='/', samesite='Lax', secure=es_segura)
    else:
        response.delete_cookie('handred_analytics', path='/')

    return response

@login_required(login_url='login')
@_sesion_activa_requerida
@permission_required('Aplicacion.view_loginsecurityaudit', raise_exception=True)
def estado_sesion_cookies(request):
    cookies_sanitizadas = {}
    for nombre, valor in request.COOKIES.items():
        if nombre.lower() in ('sessionid', 'csrftoken'):
            cookies_sanitizadas[nombre] = {'presente': bool(valor)}
        else:
            cookies_sanitizadas[nombre] = valor

    return JsonResponse({
        'servidor_request_session': {
            'session_key': {'presente': bool(request.session.session_key)},
            'is_auth': _esta_autenticado(request),
            'username': request.session.get('username', request.user.username if request.user.is_authenticated else 'Anónimo'),
            'rol_activo': _obtener_rol_usuario(request),
            'contador_visitas': request.session.get('contador_visitas', 1),
            'ultima_catastrofe': request.session.get('ultima_catastrofe'),
            'ultima_ubicacion': request.session.get('ultima_ubicacion'),
            'ultimo_filtro': request.session.get('ultimo_filtro'),
        },
        'cliente_request_cookies': cookies_sanitizadas,
    })

@ensure_csrf_cookie
def home_catastrofes(request):
    return _renderizar_portada_catastrofes(request, solo_autenticados=False)

def detalle_y_donar(request, catastrofe_id):
    catastrofe = get_object_or_404(Catastrofe.objects.select_related('ubicacion_territorial'), id=catastrofe_id)

    # Guardar en sesión
    request.session['ultima_catastrofe'] = f'{catastrofe.titulo} ({catastrofe.ubicacion})'
    request.session['ultima_catastrofe_id'] = catastrofe.id
    if catastrofe.ubicacion_territorial:
        request.session['ultima_ubicacion'] = str(catastrofe.ubicacion_territorial)
        request.session['ultima_ubicacion_id'] = catastrofe.ubicacion_territorial.id

    data = _construir_contexto_comun(request)
    donaciones_recientes = catastrofe.donaciones.all().order_by('-fecha_registro')[:10]
    centros_cercanos = CentroAcopio.objects.select_related('ubicacion').filter(
        Q(ubicacion=catastrofe.ubicacion_territorial)
        | Q(ubicacion__region__icontains=catastrofe.ubicacion)
        | Q(ubicacion__comuna__icontains=catastrofe.ubicacion)
    )[:4]

    inicial = None
    if _esta_autenticado(request):
        nombre_inicial = request.user.get_full_name().strip() or request.user.username
        inicial = {
            'nombre_donante': nombre_inicial,
            'correo_donante': request.user.email or '',
        }

    form = DonacionForm(request.POST if request.method == 'POST' else None, initial=inicial)

    if request.method == 'POST':
        if not _esta_autenticado(request):
            messages.info(request, 'Debes iniciar sesión para registrar una donación.')
            return redirect(f'/login/?next={request.path}')
        if not request.user.has_perm('Aplicacion.add_donacion'):
            raise PermissionDenied

        if not catastrofe.activa:
            messages.warning(request, 'Esta campaña de emergencia ya se encuentra cerrada y no admite nuevos aportes.')
            return redirect('detalle_y_donar', catastrofe_id=catastrofe.id)

        if form.is_valid():
            try:
                donacion = form.save(commit=False)
                donacion.catastrofe = catastrofe
                donacion.usuario_donante = request.user
                donacion.save()
                _registrar_evento_forense(
                    'DONACION_REGISTRADA',
                    request=request,
                    objetivo=f'donacion#{donacion.id:03d}',
                    detalle=f'catastrofe_id={catastrofe.id} tipo={donacion.tipo} monto={donacion.monto_estimado}',
                )
                messages.success(
                    request,
                    f'¡Muchas gracias, {donacion.nombre_donante}! Tu donación ({donacion.get_tipo_display()}) '
                    f'fue registrada exitosamente para "{catastrofe.titulo}".'
                )
                return redirect('detalle_y_donar', catastrofe_id=catastrofe.id)
            except DatabaseError:
                messages.error(request, 'Ocurrió un error en la base de datos al registrar la donación.')
        else:
            errores = '; '.join(f'{err}' for lista in form.errors.values() for err in lista)
            messages.error(request, f'Por favor corrige los datos del formulario: {errores}')

    data.update({
        'catastrofe': catastrofe,
        'form': form,
        'donaciones_recientes': donaciones_recientes,
        'centros_cercanos': centros_cercanos,
        'total_donaciones_evento': catastrofe.donaciones.count(),
    })
    return render(request, 'donaciones/detalle.html', data)

@login_required(login_url='login')
@_sesion_activa_requerida
def mis_donaciones(request):
    data = _construir_contexto_comun(request)
    donaciones = Donacion.objects.select_related(
        'catastrofe',
        'catastrofe__ubicacion_territorial',
    ).filter(usuario_donante=request.user).order_by('-fecha_registro', '-id')

    total_donaciones = donaciones.count()
    donaciones_pendientes = donaciones.filter(estado='REGISTRADA').count()
    donaciones_procesadas = total_donaciones - donaciones_pendientes

    data.update({
        'donaciones': donaciones,
        'total_donaciones': total_donaciones,
        'donaciones_pendientes': donaciones_pendientes,
        'donaciones_procesadas': donaciones_procesadas,
    })
    return render(request, 'mis_donaciones.html', data)

@login_required(login_url='login')
@_sesion_activa_requerida
def editar_donacion(request, pk):
    donacion = get_object_or_404(Donacion.objects.select_related('catastrofe'), pk=pk)
    if donacion.usuario_donante_id != request.user.id and not request.user.has_perm('Aplicacion.change_donacion'):
        raise PermissionDenied
    if donacion.estado != 'REGISTRADA':
        messages.error(request, 'Esta donación ya fue verificada o despachada y no puede modificarse.')
        return redirect('mis_donaciones')

    data = _construir_contexto_comun(request, incrementar_visita=False)
    form = DonacionForm(request.POST if request.method == 'POST' else None, instance=donacion)

    if request.method == 'POST':
        if form.is_valid():
            try:
                donacion_actualizada = form.save()
                messages.success(
                    request,
                    f'Tu donación #{donacion_actualizada.id:03d} fue actualizada correctamente.'
                )
                return redirect('mis_donaciones')
            except DatabaseError:
                messages.error(request, 'Error de base de datos al actualizar la donación.')
        else:
            messages.error(request, 'Por favor corrige los errores señalados en el formulario.')

    data.update({
        'form': form,
        'donacion': donacion,
        'titulo': f'Editar Donación #{donacion.id:03d}',
    })
    return render(request, 'editar_donacion.html', data)

@login_required(login_url='login')
@_sesion_activa_requerida
@require_POST
def eliminar_donacion(request, pk):
    donacion = get_object_or_404(Donacion, pk=pk)
    if donacion.usuario_donante_id != request.user.id and not request.user.has_perm('Aplicacion.delete_donacion'):
        raise PermissionDenied
    if donacion.estado != 'REGISTRADA':
        messages.error(request, 'Solo puedes anular donaciones que aún estén en estado Registrada.')
        return redirect('mis_donaciones')

    codigo = f'#{donacion.id:03d}'
    try:
        donacion.delete()
        _registrar_evento_forense(
            'DONACION_ANULADA',
            request=request,
            objetivo=codigo,
            detalle='estado=REGISTRADA',
        )
        messages.success(request, f'La donación {codigo} fue anulada y eliminada correctamente.')
    except ProtectedError:
        messages.error(
            request,
            f'No se pudo anular la donación {codigo} porque posee registros logísticos asociados.'
        )
    return redirect('mis_donaciones')

def _procesar_formulario_emergencia(request, instance=None):
    data = _construir_contexto_comun(request, incrementar_visita=False)
    modo_edicion = instance is not None
    form = FormCatastrofe(instance=instance)

    if request.method == 'POST':
        form = FormCatastrofe(request.POST, instance=instance)
        if form.is_valid():
            try:
                catastrofe = form.save()
                accion = 'actualizada' if modo_edicion else 'publicada'
                _registrar_evento_forense(
                    'EMERGENCIA_ACTUALIZADA' if modo_edicion else 'EMERGENCIA_PUBLICADA',
                    request=request,
                    objetivo=f'catastrofe#{catastrofe.id}',
                    detalle=f'titulo={catastrofe.titulo} activa={catastrofe.activa}',
                )
                messages.success(request, f'Emergencia "{catastrofe.titulo}" {accion} exitosamente.')
                return redirect('gestionar_emergencias')
            except DatabaseError:
                messages.error(request, 'Error de base de datos al guardar la emergencia.')
        else:
            messages.error(request, 'Por favor revisa los errores marcados en el formulario de emergencia.')

    data.update({
        'form': form,
        'catastrofe': instance,
        'titulo': f'Editar Emergencia: {instance.titulo}' if modo_edicion else 'Registrar Nueva Emergencia / Catástrofe',
        'modo_edicion': modo_edicion,
    })
    return render(request, 'donaciones/catastrofe_form.html', data)

@login_required(login_url='login')
@_sesion_activa_requerida
@permission_required('Aplicacion.change_catastrofe', raise_exception=True)
def gestionar_emergencias(request):
    data = _construir_contexto_comun(request)
    emergencias = Catastrofe.objects.select_related('ubicacion_territorial').order_by('-activa', '-fecha_ocurrencia', '-id')
    total_emergencias = emergencias.count()
    emergencias_activas = emergencias.filter(activa=True).count()
    emergencias_finalizadas = total_emergencias - emergencias_activas

    data.update({
        'emergencias': emergencias,
        'total_emergencias': total_emergencias,
        'emergencias_activas': emergencias_activas,
        'emergencias_finalizadas': emergencias_finalizadas,
    })
    return render(request, 'donaciones/gestionar_emergencias.html', data)

@login_required(login_url='login')
@_sesion_activa_requerida
@permission_required('Aplicacion.add_catastrofe', raise_exception=True)
def crear_emergencia(request):
    return _procesar_formulario_emergencia(request)

@login_required(login_url='login')
@_sesion_activa_requerida
@permission_required('Aplicacion.change_catastrofe', raise_exception=True)
def editar_emergencia(request, emergencia_id):
    catastrofe = get_object_or_404(Catastrofe, id=emergencia_id)
    return _procesar_formulario_emergencia(request, instance=catastrofe)

@login_required(login_url='login')
@_sesion_activa_requerida
@permission_required('Aplicacion.delete_catastrofe', raise_exception=True)
@require_POST
def eliminar_emergencia(request, emergencia_id):
    catastrofe = get_object_or_404(Catastrofe, id=emergencia_id)
    titulo = catastrofe.titulo
    try:
        catastrofe.delete()
        _registrar_evento_forense(
            'EMERGENCIA_ELIMINADA',
            request=request,
            objetivo=titulo,
            detalle='borrado_exitoso=True',
        )
        messages.success(request, f'La emergencia "{titulo}" fue eliminada correctamente.')
    except ProtectedError:
        messages.error(
            request,
            f'No se puede eliminar la emergencia "{titulo}" porque ya registra donaciones '
            f'ciudadanas asociadas. Puedes editarla y cambiar su estado a Finalizada.'
        )
    return redirect('gestionar_emergencias')

@login_required(login_url='login')
@_sesion_activa_requerida
@permission_required('Aplicacion.add_catastrofe', raise_exception=True)
def crear_catastrofe(request):
    return _procesar_formulario_emergencia(request)

@login_required(login_url='login')
@_sesion_activa_requerida
@permission_required('Aplicacion.change_catastrofe', raise_exception=True)
def editar_catastrofe(request, id):
    catastrofe = get_object_or_404(Catastrofe, id=id)
    return _procesar_formulario_emergencia(request, instance=catastrofe)

@login_required(login_url='login')
@_sesion_activa_requerida
@permission_required('Aplicacion.delete_catastrofe', raise_exception=True)
@require_POST
def eliminar_catastrofe(request, id):
    catastrofe = get_object_or_404(Catastrofe, id=id)
    titulo = catastrofe.titulo
    try:
        catastrofe.delete()
        _registrar_evento_forense(
            'EMERGENCIA_ELIMINADA',
            request=request,
            objetivo=titulo,
            detalle='borrado_exitoso=True',
        )
        messages.success(request, f'La emergencia "{titulo}" fue eliminada correctamente.')
    except ProtectedError:
        messages.error(
            request,
            f'No se puede eliminar la emergencia "{titulo}" porque ya registra donaciones '
            f'ciudadanas asociadas. Puedes editarla y cambiar su estado a Finalizada.'
        )
    return redirect('gestionar_emergencias')

@login_required(login_url='login')
@_sesion_activa_requerida
@permission_required('Aplicacion.ver_ubicacion', raise_exception=True)
def listar_ubicaciones(request):
    data = _construir_contexto_comun(request)
    query = request.GET.get('q', '').strip()
    criterio = request.GET.get('criterio', 'todos')

    if query:
        request.session['ultimo_filtro'] = f'Ubicación ({criterio}): {query}'
        data['sesion_ultimo_filtro'] = request.session['ultimo_filtro']
        if criterio == 'id':
            if query.isdigit():
                ubicaciones_qs = Ubicacion.objects.filter(id=int(query))
            else:
                ubicaciones_qs = Ubicacion.objects.none()
        elif criterio == 'region':
            ubicaciones_qs = Ubicacion.objects.filter(region__icontains=query)
        elif criterio == 'comuna':
            ubicaciones_qs = Ubicacion.objects.filter(comuna__icontains=query)
        else:
            condicion = Q(region__icontains=query) | Q(comuna__icontains=query)
            if query.isdigit():
                condicion |= Q(id=int(query))
            ubicaciones_qs = Ubicacion.objects.filter(condicion)
    else:
        ubicaciones_qs = Ubicacion.objects.all()

    ubicaciones_qs = ubicaciones_qs.order_by('region', 'comuna')

    paginator = Paginator(ubicaciones_qs, 15)
    page_number = request.GET.get('page')
    page_obj = paginator.get_page(page_number)

    data.update({
        'ubicaciones': page_obj,
        'page_obj': page_obj,
        'total_registros': ubicaciones_qs.count(),
        'query': query,
        'q': query,
        'criterio': criterio,
    })
    return render(request, 'ubicaciones/lista.html', data)

@login_required(login_url='login')
@_sesion_activa_requerida
@permission_required('Aplicacion.ver_ubicacion', raise_exception=True)
def detalle_ubicacion(request, id):
    ubicacion = get_object_or_404(Ubicacion, id=id)

    # Guardar en sesión
    request.session['ultima_ubicacion'] = f'{ubicacion.comuna}, {ubicacion.region}'
    request.session['ultima_ubicacion_id'] = ubicacion.id

    data = _construir_contexto_comun(request)
    centros = ubicacion.centros_acopio.select_related('coordinador').all()
    emergencias_zona = Catastrofe.objects.filter(
        Q(ubicacion_territorial=ubicacion)
        | Q(ubicacion__icontains=ubicacion.comuna)
        | Q(ubicacion__icontains=ubicacion.region)
    ).distinct()

    data.update({
        'ubicacion': ubicacion,
        'centros': centros,
        'emergencias_zona': emergencias_zona,
    })
    return render(request, 'ubicaciones/detalle.html', data)

@login_required(login_url='login')
@_sesion_activa_requerida
@permission_required('Aplicacion.add_ubicacion', raise_exception=True)
def crear_ubicacion(request):
    data = _construir_contexto_comun(request, incrementar_visita=False)
    form = FormUbicacion()

    if request.method == 'POST':
        form = FormUbicacion(request.POST)
        if form.is_valid():
            try:
                nueva_ubicacion = form.save()
                request.session['ultima_ubicacion'] = f'{nueva_ubicacion.comuna}, {nueva_ubicacion.region}'
                request.session['ultima_ubicacion_id'] = nueva_ubicacion.id
                messages.success(
                    request,
                    f'Ubicación "{nueva_ubicacion.comuna}, {nueva_ubicacion.region}" registrada exitosamente.'
                )
                return redirect('listar_ubicaciones')
            except DatabaseError:
                messages.error(request, 'Error de base de datos al intentar registrar la ubicación.')
        else:
            messages.error(request, 'No se pudo guardar la ubicación. Verifique los errores del formulario.')

    data.update({
        'form': form,
        'titulo': 'Registrar Ubicación',
        'comunas_por_region': COMUNAS_POR_REGION,
    })
    return render(request, 'ubicaciones/formulario.html', data)

@login_required(login_url='login')
@_sesion_activa_requerida
@permission_required('Aplicacion.change_ubicacion', raise_exception=True)
def editar_ubicacion(request, id=None, pk=None):
    ubicacion_id = id or pk
    ubicacion = get_object_or_404(Ubicacion, id=ubicacion_id)
    data = _construir_contexto_comun(request, incrementar_visita=False)
    form = FormUbicacion(instance=ubicacion)

    if request.method == 'POST':
        form = FormUbicacion(request.POST, instance=ubicacion)
        if form.is_valid():
            try:
                ubicacion_actualizada = form.save()
                request.session['ultima_ubicacion'] = (
                    f'{ubicacion_actualizada.comuna}, {ubicacion_actualizada.region}'
                )
                request.session['ultima_ubicacion_id'] = ubicacion_actualizada.id
                messages.success(
                    request,
                    f'Ubicación #{ubicacion.id:03d} ({ubicacion_actualizada.comuna}) actualizada exitosamente.'
                )
                return redirect('listar_ubicaciones')
            except DatabaseError:
                messages.error(request, 'Error de base de datos al actualizar la ubicación.')
        else:
            messages.error(request, 'Por favor corrige los errores señalados en el formulario.')

    data.update({
        'form': form,
        'titulo': 'Editar Ubicación',
        'ubicacion': ubicacion,
        'comunas_por_region': COMUNAS_POR_REGION,
    })
    return render(request, 'ubicaciones/formulario.html', data)

@login_required(login_url='login')
@_sesion_activa_requerida
@permission_required('Aplicacion.delete_ubicacion', raise_exception=True)
@require_POST
def eliminar_ubicacion(request, id=None, pk=None):
    ubicacion_id = id or pk
    ubicacion = get_object_or_404(Ubicacion, id=ubicacion_id)
    nombre_ubicacion = f'{ubicacion.comuna}, {ubicacion.region}'
    try:
        ubicacion.delete()
        if request.session.get('ultima_ubicacion_id') == ubicacion_id:
            request.session.pop('ultima_ubicacion', None)
            request.session.pop('ultima_ubicacion_id', None)
        messages.success(request, f'Ubicación "{nombre_ubicacion}" eliminada correctamente.')
    except ProtectedError:
        messages.error(
            request,
            f'No se puede eliminar "{nombre_ubicacion}": la ubicación está siendo utilizada '
            f'por un centro de acopio activo o un evento de emergencia.'
        )
    return redirect('listar_ubicaciones')
