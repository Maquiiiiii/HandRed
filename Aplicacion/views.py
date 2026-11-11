"""
Controladores / Vistas de la aplicación HandRed (Arquitectura MVT).
Cubre:
- Criterio 3: Operaciones CRUD completas con ModelForms, validaciones,
  manejo de excepciones (`ProtectedError`, `IntegrityError`) y `messages.warning`/`success`.
- Criterios 7, 8 y 9:
  1. Registro público (`/registro/`) exclusivo para el rol `DONANTE` (sin selector de rol).
  2. Creación de perfiles privilegiados (`COORDINADOR`, `TRANSPORTISTA`, `ADMINISTRADOR`)
     restringida exclusivamente al `ADMINISTRADOR` (`/admin/` y `/gestion/usuarios/`).
  3. Obligatoriedad de autenticación para registrar donaciones (`messages.info`).
  4. Bloqueo de usuarios anónimos en el listado general de ubicaciones/centros (`messages.warning`).
  5. Módulo logístico para el rol `TRANSPORTISTA` (`/logistica/`) permitiendo consultar rutas/centros
     y actualizar el estado de traslado de las donaciones (`EN_TRANSITO`, `ENTREGADA`).
- Criterios 10, 11 y 12: Sesiones reales en servidor (`request.session`) y consentimiento
  de cookies en cliente (`cookie_consent`).
"""

from decimal import Decimal, InvalidOperation
from functools import wraps

from django.shortcuts import render, redirect, get_object_or_404
from django.contrib.auth import authenticate, login, logout
from django.contrib.auth.models import User, Group
from django.contrib import messages
from django.core.paginator import Paginator
from django.utils import timezone
from django.utils.http import url_has_allowed_host_and_scheme
from django.db import IntegrityError, DatabaseError
from django.db.models import Q
from django.db.models.deletion import ProtectedError
from django.http import HttpResponse, JsonResponse
from django.urls import reverse_lazy
from django.views.generic import ListView, CreateView, UpdateView, DeleteView

from .models import (
    Rol,
    Perfil,
    LoginSecurityAudit,
    Usuario,
    Catastrofe,
    Donacion,
    Ubicacion,
    CentroAcopio,
)
from .forms import (
    FormularioLogin,
    FormularioRegistroDonante,
    FormularioUsuarioPrivilegiado,
    FormUbicacion,
    UbicacionForm,
    FormCatastrofe,
    FormDonacion,
)

ROLES_PERMITIDOS = ('ADMINISTRADOR', 'COORDINADOR', 'DONANTE', 'TRANSPORTISTA')
ROLES_GESTION = ('ADMINISTRADOR', 'COORDINADOR')
ROLES_LOGISTICA = ('ADMINISTRADOR', 'COORDINADOR', 'TRANSPORTISTA')
ONE_YEAR_SECONDS = 31536000  # 1 año en segundos (365 días)


# ==============================================================================
# FUNCIONES AUXILIARES DE ROLES, PERMISOS Y SESIONES
# ==============================================================================

def _obtener_rol_usuario(request):
    """
    Determina el rol activo del usuario combinando Django Auth (User, Superuser,
    Groups, Perfil OneToOne) y las variables de sesión activas.
    """
    if request.user.is_authenticated:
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

    rol_sesion = request.session.get('perfil', 'DONANTE')
    return rol_sesion if rol_sesion in ROLES_PERMITIDOS else 'DONANTE'


def _esta_autenticado(request):
    """Verifica si el usuario tiene sesión válida en Django Auth o en request.session."""
    return bool(request.user.is_authenticated or request.session.get('is_auth', False))


def _sincronizar_usuario_django(usuario_bd, raw_password=None):
    """
    Garantiza que todo usuario validado en la tabla `usuarios` cuente con su
    contraparte en `auth_user` y su `Perfil` (OneToOneField).
    """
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
    return user_django


def _obtener_preferencias_perfil(usuario_bd=None, user_django=None):
    """Obtiene el rol y preferencias de notificaciones del usuario autenticado."""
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


def rol_requerido(*roles_permitidos):
    """
    Decorador de control de acceso basado en roles (RBAC) y autenticación nativa.
    - Si el usuario no ha iniciado sesión, redirige a `login` con `messages.warning`.
    - Si el usuario está autenticado pero su rol no tiene privilegios suficientes,
      bloquea el acceso directo por URL y redirige con `messages.error`.
    """
    def decorator(view_func):
        @wraps(view_func)
        def _wrapped_view(request, *args, **kwargs):
            if not _esta_autenticado(request):
                messages.warning(
                    request,
                    'Acceso restringido: debes iniciar sesión para acceder a este módulo.'
                )
                return redirect(f"/login/?next={request.path}")

            rol_actual = _obtener_rol_usuario(request)
            if roles_permitidos and rol_actual not in roles_permitidos and not request.user.is_superuser:
                messages.error(
                    request,
                    f'Permiso denegado: tu rol actual ({rol_actual}) no está autorizado para ejecutar esta acción. '
                    f'Se requiere perfil de {", ".join(roles_permitidos)}.'
                )
                if 'ubicacion' in request.path and _esta_autenticado(request):
                    return redirect('listar_ubicaciones')
                return redirect('home')

            return view_func(request, *args, **kwargs)
        return _wrapped_view
    return decorator


def _construir_contexto_comun(request, incrementar_visita=True):
    """
    Construye el contexto transversal de Sesiones (`request.session`) y Cookies
    (`request.COOKIES`) para todas las vistas de la aplicación.
    """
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
    es_admin = is_auth and (rol_activo == 'ADMINISTRADOR' or request.user.is_superuser)
    es_gestor = is_auth and (rol_activo in ROLES_GESTION or request.user.is_superuser)
    es_logistica = is_auth and (rol_activo in ROLES_LOGISTICA or request.user.is_superuser)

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


# ==============================================================================
# CRITERIOS 7, 8 Y 9: REGISTRO PÚBLICO (SOLO DONANTE), LOGIN Y LOGOUT SEGURO
# ==============================================================================

def registro_view(request):
    """
    Vista de registro público (`/registro/`).
    Por regla de negocio estricta, cualquier usuario registrado por esta vía
    recibe única y exclusivamente el rol de `DONANTE` (sin selector de roles).
    """
    if _esta_autenticado(request):
        return redirect('dashboard')

    form = FormularioRegistroDonante(request.POST or None)
    if request.method == 'POST' and form.is_valid():
        username = form.cleaned_data['username']
        nombres = form.cleaned_data['nombres']
        apellidos = form.cleaned_data['apellidos']
        email = form.cleaned_data['email']
        rut = form.cleaned_data.get('rut', '')
        telefono = form.cleaned_data.get('telefono', '')
        password = form.cleaned_data['password']

        try:
            # 1. Crear usuario nativo en Django Auth (siempre sin privilegios de staff/superuser)
            user_django = User.objects.create_user(
                username=username,
                email=email,
                password=password,
                first_name=nombres,
                last_name=apellidos,
                is_staff=False,
                is_superuser=False,
            )
            grupo_donante, _ = Group.objects.get_or_create(name='Donante')
            user_django.groups.add(grupo_donante)

            # 2. Asociar Perfil OneToOne con rol fijo DONANTE
            Perfil.objects.create(
                user=user_django,
                rol='DONANTE',
                rut=rut or None,
                telefono=telefono or None,
                organizacion='Donante Ciudadano',
                preferencia_notificaciones=True,
            )

            # Sincronizar el usuario de dominio.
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

            # 4. Iniciar sesión automáticamente como Donante
            login(request, user_django)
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

    return render(request, 'donaciones/registro.html', {'form': form})


def _obtener_ip_cliente(request):
    """Extrae la dirección IP del cliente considerando cabeceras de proxy o conexión directa."""
    x_forwarded_for = request.META.get('HTTP_X_FORWARDED_FOR')
    if x_forwarded_for:
        return x_forwarded_for.split(',')[0].strip()
    return request.META.get('REMOTE_ADDR', '127.0.0.1')


def _obtener_o_crear_auditoria_login(username, ip_address=None):
    """
    Obtiene o inicializa el registro `LoginSecurityAudit` para un nombre de usuario
    y lo mantiene sincronizado con `User`, `Perfil` y `Usuario`.
    """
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

    # Sincronizar si el Perfil tenía estado de bloqueo previo cargado directamente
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
    """
    Reinicia a cero el contador de fallos, limpia marcas temporales de castigo
    y reactiva la cuenta (`is_active = True`) tanto en Django Auth como en Dominio.
    """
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
    """
    Vista de inicio de sesión con Sistema Antifuerza Bruta Escalonado:
    - 3 fallos acumulados  -> Bloqueo temporal por 20 segundos.
    - 6 fallos acumulados  -> Bloqueo temporal por 5 minutos.
    - 9 fallos acumulados  -> Bloqueo temporal por 30 minutos.
    - 12 fallos acumulados -> Bloqueo Permanente (Permaban) e inactivación de cuenta.
    - Si el usuario acierta sus credenciales fuera de un periodo de castigo activo,
      el contador de intentos fallidos se reinicia automáticamente a cero.
    """
    if _esta_autenticado(request):
        return redirect('dashboard')

    form = FormularioLogin(request, data=request.POST or None)

    if request.method == 'POST':
        usuario = request.POST.get('username', '').strip()
        clave = request.POST.get('password', '')
        next_url = request.POST.get('next') or request.GET.get('next')
        ip_cliente = _obtener_ip_cliente(request)
        ahora = timezone.now()

        if not usuario:
            messages.error(request, 'Debes ingresar tu nombre de usuario.')
            return render(request, 'donaciones/login.html', {'form': form})

        audit, user_django = _obtener_o_crear_auditoria_login(usuario, ip_address=ip_cliente)

        # ----------------------------------------------------------------------
        # 1. VERIFICAR SI EL USUARIO TIENE BLOQUEO PERMANENTE (PERMABAN)
        # ----------------------------------------------------------------------
        es_permaban = (
            audit.is_banned
            or audit.estado_bloqueo == 'PERMANENTE'
            or (user_django and hasattr(user_django, 'perfil') and user_django.perfil.is_banned)
            or (user_django and not user_django.is_active and audit.intentos_fallidos >= 12)
        )
        if es_permaban:
            messages.error(
                request,
                f'Cuenta bloqueada permanentemente (Permaban) tras registrar {max(audit.intentos_fallidos, 12)} '
                f'intentos fallidos. Tu cuenta se encuentra desactivada; solicita el desbloqueo al Superadministrador.'
            )
            return render(request, 'donaciones/login.html', {
                'form': form,
                'audit': audit,
                'bloqueado_permanente': True,
                'intentos_fallidos': max(audit.intentos_fallidos, 12),
            })

        # ----------------------------------------------------------------------
        # 2. VERIFICAR SI EL USUARIO ESTÁ EN CASTIGO TEMPORAL ACTIVO
        # ----------------------------------------------------------------------
        if audit.esta_bloqueado_temporalmente(ahora=ahora):
            seg_restantes = audit.segundos_restantes(ahora=ahora)
            tiempo_legible = audit.tiempo_restante_legible(ahora=ahora)
            messages.error(
                request,
                f'Acceso bloqueado temporalmente por intentos fallidos ({audit.intentos_fallidos} fallos). '
                f'Intenta nuevamente en {tiempo_legible} ({seg_restantes} segundos restantes).'
            )
            return render(request, 'donaciones/login.html', {
                'form': form,
                'audit': audit,
                'bloqueado_temporal': True,
                'segundos_restantes': seg_restantes,
                'tiempo_restante_legible': tiempo_legible,
                'intentos_fallidos': audit.intentos_fallidos,
            })

        # ----------------------------------------------------------------------
        # 3. VALIDACIÓN DE CREDENCIALES (SIN PENALIZACIÓN TEMPORAL ACTIVA)
        # ----------------------------------------------------------------------
        autenticado = False
        rol_perfil = 'DONANTE'
        notificaciones_pref = 'true'

        username_auth = user_django.username if user_django else usuario
        user_autenticado = authenticate(request, username=username_auth, password=clave)

        if user_autenticado is not None and user_autenticado.is_active:
            user_django = user_autenticado
            autenticado = True
            rol_perfil, notificaciones_pref = _obtener_preferencias_perfil(user_django=user_django)
        else:
            # Verificación de respaldo contra tabla de dominio `usuarios`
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

        # ----------------------------------------------------------------------
        # 4. ÉXITO: REINICIAR CONTADOR DE FALLOS A CERO E INICIAR SESIÓN
        # ----------------------------------------------------------------------
        if autenticado and user_django is not None:
            audit.user = user_django
            audit.restablecer()

            login(request, user_django)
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

            if next_url and url_has_allowed_host_and_scheme(next_url, allowed_hosts={request.get_host()}):
                response = redirect(next_url)
            else:
                response = redirect('dashboard')

            if cookie_consent == 'accepted':
                response.set_cookie('lang', 'es-cl', max_age=3600, path='/', samesite='Lax')
                response.set_cookie('perfil', rol_perfil, max_age=3600, path='/', samesite='Lax')
                response.set_cookie('notificaciones', notificaciones_pref, max_age=3600, path='/', samesite='Lax')
            else:
                response.delete_cookie('lang', path='/')
                response.delete_cookie('perfil', path='/')
                response.delete_cookie('notificaciones', path='/')
                response.delete_cookie('handred_analytics', path='/')

            return response

        # ----------------------------------------------------------------------
        # 5. FALLO DE AUTENTICACIÓN: APLICAR ESCALA ANTIFUERZA BRUTA (3/6/9/12)
        # ----------------------------------------------------------------------
        fallos = audit.registrar_intento_fallido(ip_address=ip_cliente, ahora=ahora)

        if fallos >= 12:
            messages.error(
                request,
                'Bloqueo Permanente (Permaban): Has alcanzado 12 intentos fallidos consecutivos. '
                'Tu cuenta ha sido desactivada por seguridad. Contacta al Superadministrador para su restablecimiento.'
            )
            return render(request, 'donaciones/login.html', {
                'form': form,
                'audit': audit,
                'bloqueado_permanente': True,
                'intentos_fallidos': fallos,
            })
        elif fallos == 9:
            messages.error(
                request,
                'Has acumulado 9 intentos fallidos. Tu cuenta ha sido bloqueada temporalmente por 30 minutos (1800 segundos restantes).'
            )
            return render(request, 'donaciones/login.html', {
                'form': form,
                'audit': audit,
                'bloqueado_temporal': True,
                'segundos_restantes': 1800,
                'tiempo_restante_legible': '30 minutos',
                'intentos_fallidos': fallos,
            })
        elif fallos == 6:
            messages.error(
                request,
                'Has acumulado 6 intentos fallidos. Tu cuenta ha sido bloqueada temporalmente por 5 minutos (300 segundos restantes).'
            )
            return render(request, 'donaciones/login.html', {
                'form': form,
                'audit': audit,
                'bloqueado_temporal': True,
                'segundos_restantes': 300,
                'tiempo_restante_legible': '5 minutos',
                'intentos_fallidos': fallos,
            })
        elif fallos == 3:
            messages.error(
                request,
                'Has acumulado 3 intentos fallidos. Tu cuenta ha sido bloqueada temporalmente por 20 segundos (20 segundos restantes).'
            )
            return render(request, 'donaciones/login.html', {
                'form': form,
                'audit': audit,
                'bloqueado_temporal': True,
                'segundos_restantes': 20,
                'tiempo_restante_legible': '20 segundos',
                'intentos_fallidos': fallos,
            })
        else:
            restantes_escalon = 3 - (fallos % 3)
            messages.error(
                request,
                f'Nombre de usuario o contraseña incorrectos (Intento fallido #{fallos} de 12). '
                f'Te queda(n) {restantes_escalon} intento(s) antes del próximo bloqueo de seguridad.'
            )
            return render(request, 'donaciones/login.html', {
                'form': form,
                'audit': audit,
                'intentos_fallidos': fallos,
            })

    return render(request, 'donaciones/login.html', {'form': form})


def logout_view(request):
    """
    Cierre de sesión seguro: destruye la sesión activa en el servidor
    (`logout` + `request.session.flush()`) y limpia las cookies de perfil.
    """
    nombre_previo = (
        request.user.username
        if request.user.is_authenticated
        else request.session.get('username', 'Usuario')
    )
    if request.user.is_authenticated:
        logout(request)

    request.session.flush()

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


# ==============================================================================
# GESTIÓN DE PERFILES PRIVILEGIADOS (EXCLUSIVO PARA ADMINISTRADOR)
# ==============================================================================

@rol_requerido('ADMINISTRADOR')
def gestionar_usuarios_roles(request):
    """
    Panel interno exclusivo para el rol ADMINISTRADOR que permite crear y asignar
    usuarios con roles privilegiados (`COORDINADOR`, `TRANSPORTISTA`, `ADMINISTRADOR`).
    """
    contexto = _construir_contexto_comun(request, incrementar_visita=False)
    form = FormularioUsuarioPrivilegiado(request.POST or None)

    if request.method == 'POST' and form.is_valid():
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

            mapa_grupos = {
                'ADMINISTRADOR': 'Administrador',
                'COORDINADOR': 'Gestor de Centro',
                'TRANSPORTISTA': 'Transportista',
                'DONANTE': 'Donante',
            }
            grp_obj, _ = Group.objects.get_or_create(name=mapa_grupos.get(rol_asignado, 'Donante'))
            u_django.groups.set([grp_obj])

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
            return redirect('gestionar_usuarios_roles')
        except DatabaseError:
            messages.error(request, 'Error al guardar el usuario privilegiado en la base de datos.')

    perfiles_sistema = Perfil.objects.select_related('user').all().order_by('rol', 'user__username')
    contexto.update({
        'form': form,
        'perfiles_sistema': perfiles_sistema,
    })
    return render(request, 'donaciones/gestion_usuarios.html', contexto)


# ==============================================================================
# PANEL DE DESBANEO Y GESTIÓN DE SEGURIDAD (EXCLUSIVO PARA SUPERADMIN / ADMIN)
# ==============================================================================

def _sincronizar_usuarios_bloqueados_con_auditoria():
    """
    Asegura que cualquier cuenta desactivada o con bloqueo en `Perfil`/`User`
    tenga su registro espejo en `LoginSecurityAudit` para mostrarse en el panel.
    """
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


@rol_requerido('ADMINISTRADOR')
def panel_desbloqueo_view(request):
    """
    Panel de Desbaneo y Gestión de Seguridad accesible únicamente por Superadmin / Administrador.
    - Lista usuarios actualmente bloqueados (sanción temporal activa y baneo permanente / Permaban).
    - Muestra: Usuario, Correo, Rol, Número de fallos registrados, Fecha del último intento y Estado actual.
    - Permite ejecutar la acción "Desbloquear / Restablecer Usuario": reinicia fallos a 0,
      limpia marcas temporales, reactiva `is_active = True` y notifica con `messages.success`.
    """
    contexto = _construir_contexto_comun(request, incrementar_visita=False)

    if request.method == 'POST':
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
            estado_texto = "Baneado Permanentemente"
            tipo_sancion = "PERMANENTE"
            total_permanentes += 1
        elif es_temporal:
            estado_texto = f"Bloqueado temporalmente: restan {item.tiempo_restante_legible(ahora=ahora)}"
            tipo_sancion = "TEMPORAL"
            total_temporales += 1
        elif item.intentos_fallidos > 0:
            estado_texto = f"Castigo temporal expirado ({item.intentos_fallidos} fallo(s) registrado(s))"
            tipo_sancion = "OBSERVACION"
        else:
            continue

        registro_info = {
            'audit_id': item.id,
            'user_id': user_ref.id if user_ref else None,
            'username': item.username,
            'nombre_completo': f"{user_ref.first_name} {user_ref.last_name}".strip() if user_ref else item.username,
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

    contexto.update({
        'usuarios_bloqueados': usuarios_bloqueados,
        'usuarios_en_observacion': usuarios_en_observacion,
        'total_bloqueados': len(usuarios_bloqueados),
        'total_temporales': total_temporales,
        'total_permanentes': total_permanentes,
        'total_observacion': len(usuarios_en_observacion),
    })
    return render(request, 'donaciones/panel_desbloqueo.html', contexto)


@rol_requerido('ADMINISTRADOR')
def desbloquear_usuario_view(request, user_id):
    """
    Acción dedicada (POST) para desbloquear y restablecer un usuario por su ID de `User`.
    Reinicia el contador de fallos a 0, limpia marcas temporales, reactiva `is_active = True`
    y emite `messages.success`.
    """
    user_obj = get_object_or_404(User, id=user_id)
    if request.method == 'POST':
        audit_obj = LoginSecurityAudit.objects.filter(
            Q(user=user_obj) | Q(username__iexact=user_obj.username)
        ).first()
        _ejecutar_desbloqueo_usuario(user_django=user_obj, audit=audit_obj)
        messages.success(
            request,
            f'El usuario "{user_obj.username}" ha sido desbloqueado y restablecido exitosamente '
            f'(0 intentos fallidos, cuenta reactivada).'
        )
    return redirect('panel_desbloqueo')


@rol_requerido('ADMINISTRADOR')
def desbloquear_auditoria_view(request, audit_id):
    """
    Acción dedicada (POST) para desbloquear y restablecer un registro `LoginSecurityAudit` por su ID.
    """
    audit_obj = get_object_or_404(LoginSecurityAudit, id=audit_id)
    if request.method == 'POST':
        nombre = _ejecutar_desbloqueo_usuario(user_django=audit_obj.user, audit=audit_obj)
        messages.success(
            request,
            f'El usuario "{nombre}" ha sido desbloqueado y restablecido exitosamente '
            f'(0 intentos fallidos, cuenta reactivada).'
        )
    return redirect('panel_desbloqueo')


# ==============================================================================
# MÓDULO LOGÍSTICO Y DE DESPACHO (ROL TRANSPORTISTA, COORDINADOR Y ADMIN)
# ==============================================================================

@rol_requerido('TRANSPORTISTA', 'COORDINADOR', 'ADMINISTRADOR')
def panel_logistica(request):
    """
    Vista operativa para el rol `TRANSPORTISTA` (y gestores):
    Permite consultar los centros de acopio/rutas asignadas y actualizar el estado
    de traslado de las donaciones (`REGISTRADA`, `VERIFICADA`, `EN_TRANSITO`, `ENTREGADA`).
    """
    contexto = _construir_contexto_comun(request)
    estado_filtro = request.GET.get('estado', '').strip().upper()

    donaciones_qs = Donacion.objects.select_related('catastrofe', 'catastrofe__ubicacion_territorial').all()
    if estado_filtro in dict(Donacion.ESTADO_DONACION):
        donaciones_qs = donaciones_qs.filter(estado=estado_filtro)

    centros_operativos = CentroAcopio.objects.select_related('ubicacion', 'coordinador').all()

    contexto.update({
        'donaciones_logistica': donaciones_qs,
        'centros_operativos': centros_operativos,
        'estado_filtro': estado_filtro,
        'estados_choices': Donacion.ESTADO_DONACION,
    })
    return render(request, 'donaciones/logistica.html', contexto)


@rol_requerido('TRANSPORTISTA', 'COORDINADOR', 'ADMINISTRADOR')
def actualizar_estado_donacion(request, donacion_id):
    """
    Permite al Transportista (o Coordinador/Administrador) actualizar el estado
    de despacho de un aporte humanitario (`VERIFICADA`, `EN_TRANSITO`, `ENTREGADA`).
    """
    donacion = get_object_or_404(Donacion, id=donacion_id)
    if request.method == 'POST':
        nuevo_estado = request.POST.get('estado', '').strip().upper()
        estados_validos = dict(Donacion.ESTADO_DONACION)
        if nuevo_estado in estados_validos:
            donacion.estado = nuevo_estado
            donacion.save(update_fields=['estado'])
            messages.success(
                request,
                f'Estado de despacho de la donación #{donacion.id:03d} ({donacion.detalle_o_monto}) '
                f'actualizado a "{estados_validos[nuevo_estado]}".'
            )
        else:
            messages.error(request, 'El estado de traslado seleccionado no es válido.')
    return redirect('panel_logistica')


# ==============================================================================
# CRITERIOS 10, 11 Y 12: DASHBOARD, SESIONES Y CONSENTIMIENTO DE COOKIES
# ==============================================================================

def dashboard(request):
    """Panel principal protegido para usuarios autenticados."""
    if not _esta_autenticado(request):
        messages.warning(request, 'Por favor, inicia sesión para acceder a tu panel operativo.')
        return redirect('login')

    contexto = _construir_contexto_comun(request)
    catastrofes = Catastrofe.objects.select_related('ubicacion_territorial').all().order_by('-fecha_ocurrencia', '-id')
    total_activas = sum(1 for c in catastrofes if c.activa)

    contexto.update({
        'catastrofes': catastrofes,
        'total_activas': total_activas,
    })
    response = render(request, 'donaciones/home.html', contexto)

    if contexto['cookie_consent'] == 'accepted' and 'lang' not in request.COOKIES:
        response.set_cookie('lang', 'es-cl', max_age=3600, path='/', samesite='Lax')

    return response


def configurar_cookies_perfil(request):
    """
    Endpoint GDPR / ePrivacy para registrar el consentimiento (`cookie_consent` por 1 año)
    y activar o eliminar las cookies no esenciales.
    """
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

    pref_enabled = request.POST.get('preferences', 'true').strip().lower() == 'true'
    analytics_enabled = request.POST.get('analytics', 'true').strip().lower() == 'true'

    request.session['mostrar_cookies'] = False

    es_ajax = request.headers.get('X-Requested-With') == 'XMLHttpRequest'
    if es_ajax:
        response = JsonResponse({
            'status': 'ok',
            'cookie_consent': consent,
            'preferences': pref_enabled if consent == 'accepted' else False,
            'analytics': analytics_enabled if consent == 'accepted' else False,
        })
    elif request.headers.get('Accept', '').find('text/html') != -1:
        response = redirect('dashboard' if _esta_autenticado(request) else 'home')
    else:
        response = HttpResponse(
            f"Preferencias actualizadas para {request.session.get('username', 'Anónimo')} "
            f"(idioma previo: {lang_actual})"
        )

    if consent == 'rejected' or (not pref_enabled and not analytics_enabled):
        response.set_cookie('cookie_consent', 'rejected', max_age=ONE_YEAR_SECONDS, path='/', samesite='Lax')
        response.delete_cookie('lang', path='/')
        response.delete_cookie('perfil', path='/')
        response.delete_cookie('notificaciones', path='/')
        response.delete_cookie('handred_analytics', path='/')
    else:
        response.set_cookie('cookie_consent', 'accepted', max_age=ONE_YEAR_SECONDS, path='/', samesite='Lax')
        if pref_enabled:
            response.set_cookie('lang', nuevo_lang, max_age=3600, path='/', samesite='Lax')
            response.set_cookie('perfil', nuevo_perfil, max_age=3600, path='/', samesite='Lax')
            response.set_cookie('notificaciones', notificaciones, max_age=3600, path='/', samesite='Lax')
        else:
            response.delete_cookie('lang', path='/')
            response.delete_cookie('perfil', path='/')
            response.delete_cookie('notificaciones', path='/')

        if analytics_enabled:
            response.set_cookie('handred_analytics', 'enabled', max_age=3600, path='/', samesite='Lax')
        else:
            response.delete_cookie('handred_analytics', path='/')

    return response


def estado_sesion_cookies(request):
    """Endpoint JSON de diagnóstico técnico para comparar `request.session` vs `request.COOKIES`."""
    return JsonResponse({
        'servidor_request_session': {
            'session_key': request.session.session_key,
            'is_auth': _esta_autenticado(request),
            'username': request.session.get('username', request.user.username if request.user.is_authenticated else 'Anónimo'),
            'rol_activo': _obtener_rol_usuario(request),
            'contador_visitas': request.session.get('contador_visitas', 1),
            'ultima_catastrofe': request.session.get('ultima_catastrofe'),
            'ultima_ubicacion': request.session.get('ultima_ubicacion'),
            'ultimo_filtro': request.session.get('ultimo_filtro'),
        },
        'cliente_request_cookies': dict(request.COOKIES),
    })


# ==============================================================================
# GESTIÓN DE CATÁSTROFES Y REGISTRO AUTENTICADO DE DONACIONES
# ==============================================================================

def home_catastrofes(request):
    """
    Vista pública principal (`home.html`).
    Muestra únicamente las alertas y catástrofes vigentes para visitantes no autenticados.
    """
    contexto = _construir_contexto_comun(request)
    tipo_filtro = request.GET.get('tipo', '').strip().upper()
    busqueda = request.GET.get('q', '').strip()

    catastrofes = Catastrofe.objects.select_related('ubicacion_territorial').all().order_by('-fecha_ocurrencia', '-id')

    if tipo_filtro in dict(Catastrofe.TIPO_CHOICES):
        catastrofes = catastrofes.filter(tipo=tipo_filtro)
        request.session['ultimo_filtro'] = f"Tipo: {dict(Catastrofe.TIPO_CHOICES)[tipo_filtro]}"
        contexto['sesion_ultimo_filtro'] = request.session['ultimo_filtro']

    if busqueda:
        catastrofes = catastrofes.filter(
            Q(titulo__icontains=busqueda)
            | Q(ubicacion__icontains=busqueda)
            | Q(descripcion__icontains=busqueda)
        )
        request.session['ultimo_filtro'] = f"Búsqueda: {busqueda}"
        contexto['sesion_ultimo_filtro'] = request.session['ultimo_filtro']

    total_activas = Catastrofe.objects.filter(activa=True).count()

    contexto.update({
        'catastrofes': catastrofes,
        'total_activas': total_activas,
        'tipo_filtro': tipo_filtro,
        'busqueda': busqueda,
    })
    response = render(request, 'donaciones/home.html', contexto)

    if contexto['cookie_consent'] == 'accepted' and 'lang' not in request.COOKIES:
        response.set_cookie('lang', 'es-cl', max_age=3600, path='/', samesite='Lax')

    return response


def detalle_y_donar(request, catastrofe_id):
    """
    Vista de detalle de una catástrofe, sus centros de acopio vinculados y
    registro de donaciones.
    REGLA DE NEGOCIO: Para registrar una donación (POST), el usuario debe estar
    obligatoriamente autenticado; si es anónimo, es redirigido a `login` con `messages.info`.
    """
    catastrofe = get_object_or_404(Catastrofe.objects.select_related('ubicacion_territorial'), id=catastrofe_id)

    request.session['ultima_catastrofe'] = f"{catastrofe.titulo} ({catastrofe.ubicacion})"
    request.session['ultima_catastrofe_id'] = catastrofe.id
    if catastrofe.ubicacion_territorial:
        request.session['ultima_ubicacion'] = str(catastrofe.ubicacion_territorial)
        request.session['ultima_ubicacion_id'] = catastrofe.ubicacion_territorial.id

    contexto = _construir_contexto_comun(request)
    donaciones_recientes = catastrofe.donaciones.all().order_by('-fecha_registro')[:10]
    centros_cercanos = CentroAcopio.objects.select_related('ubicacion').filter(
        Q(ubicacion=catastrofe.ubicacion_territorial)
        | Q(ubicacion__region__icontains=catastrofe.ubicacion)
        | Q(ubicacion__comuna__icontains=catastrofe.ubicacion)
    )[:4]

    if request.method == 'POST':
        # Obligatoriedad de autenticación para donar
        if not _esta_autenticado(request):
            messages.info(request, 'Debes iniciar sesión para registrar una donación.')
            return redirect(f"/login/?next={request.path}")

        if not catastrofe.activa:
            messages.warning(request, 'Esta campaña de emergencia ya se encuentra cerrada y no admite nuevos aportes.')
            return redirect('detalle_y_donar', catastrofe_id=catastrofe.id)

        nombre = (request.POST.get('nombre') or contexto['user']).strip()
        correo = (request.POST.get('correo') or (request.user.email if request.user.is_authenticated else '')).strip()
        tipo = (request.POST.get('tipo') or 'COMIDA').strip()
        detalle = (request.POST.get('detalle') or '').strip()
        monto_raw = (request.POST.get('monto_estimado') or '0').strip()

        try:
            monto_estimado = Decimal(monto_raw) if monto_raw else Decimal('0.00')
            if monto_estimado < 0:
                monto_estimado = Decimal('0.00')
        except InvalidOperation:
            monto_estimado = Decimal('0.00')

        form_donacion = FormDonacion({
            'nombre_donante': nombre,
            'correo_donante': correo,
            'tipo': tipo,
            'monto_estimado': monto_estimado,
            'detalle_o_monto': detalle,
        })

        if form_donacion.is_valid():
            try:
                donacion = form_donacion.save(commit=False)
                donacion.catastrofe = catastrofe
                if request.user.is_authenticated:
                    donacion.usuario_donante = request.user
                donacion.save()
                messages.success(
                    request,
                    f'¡Muchas gracias, {donacion.nombre_donante}! Tu donación ({donacion.get_tipo_display()}) '
                    f'fue registrada exitosamente para "{catastrofe.titulo}".'
                )
                return redirect('detalle_y_donar', catastrofe_id=catastrofe.id)
            except DatabaseError:
                messages.error(request, 'Ocurrió un error en la base de datos al registrar la donación.')
        else:
            errores = "; ".join(
                f"{err}" for lista in form_donacion.errors.values() for err in lista
            )
            messages.error(request, f'Por favor corrige los datos del formulario: {errores}')

    contexto.update({
        'catastrofe': catastrofe,
        'donaciones_recientes': donaciones_recientes,
        'centros_cercanos': centros_cercanos,
        'total_donaciones_evento': catastrofe.donaciones.count(),
    })
    return render(request, 'donaciones/detalle.html', contexto)


@rol_requerido('ADMINISTRADOR', 'COORDINADOR')
def crear_catastrofe(request):
    """Permite a Coordinadores y Administradores registrar una nueva alerta de catástrofe."""
    contexto = _construir_contexto_comun(request, incrementar_visita=False)
    if request.method == 'POST':
        form = FormCatastrofe(request.POST)
        if form.is_valid():
            try:
                catastrofe = form.save()
                messages.success(request, f'Emergencia "{catastrofe.titulo}" publicada exitosamente.')
                return redirect('detalle_y_donar', catastrofe_id=catastrofe.id)
            except DatabaseError:
                messages.error(request, 'Error de base de datos al guardar la emergencia.')
        else:
            messages.error(request, 'Por favor revisa los errores en el formulario de emergencia.')
    else:
        form = FormCatastrofe()

    contexto.update({
        'form': form,
        'titulo': 'Registrar Nueva Emergencia / Catástrofe',
        'modo_edicion': False,
    })
    return render(request, 'donaciones/catastrofe_form.html', contexto)


@rol_requerido('ADMINISTRADOR', 'COORDINADOR')
def editar_catastrofe(request, id):
    """Permite a Coordinadores y Administradores actualizar los datos de una catástrofe."""
    catastrofe = get_object_or_404(Catastrofe, id=id)
    contexto = _construir_contexto_comun(request, incrementar_visita=False)

    if request.method == 'POST':
        form = FormCatastrofe(request.POST, instance=catastrofe)
        if form.is_valid():
            try:
                form.save()
                messages.success(request, f'Emergencia "{catastrofe.titulo}" actualizada correctamente.')
                return redirect('detalle_y_donar', catastrofe_id=catastrofe.id)
            except DatabaseError:
                messages.error(request, 'Error al actualizar la emergencia en la base de datos.')
        else:
            messages.error(request, 'Por favor corrige los campos marcados en el formulario.')
    else:
        form = FormCatastrofe(instance=catastrofe)

    contexto.update({
        'form': form,
        'catastrofe': catastrofe,
        'titulo': f'Editar Emergencia: {catastrofe.titulo}',
        'modo_edicion': True,
    })
    return render(request, 'donaciones/catastrofe_form.html', contexto)


@rol_requerido('ADMINISTRADOR', 'COORDINADOR')
def eliminar_catastrofe(request, id):
    """
    Elimina una catástrofe previa confirmación. Si existen donaciones asociadas
    protegidas por `ProtectedError`, captura la excepción y notifica con `messages.warning`.
    """
    catastrofe = get_object_or_404(Catastrofe, id=id)
    contexto = _construir_contexto_comun(request, incrementar_visita=False)

    if request.method == 'POST':
        titulo = catastrofe.titulo
        try:
            catastrofe.delete()
            messages.success(request, f'La emergencia "{titulo}" fue eliminada correctamente.')
            return redirect('home')
        except (ProtectedError, IntegrityError):
            messages.warning(
                request,
                f'No se puede eliminar la emergencia "{titulo}" porque ya registra donaciones '
                f'ciudadanas asociadas. Puedes cambiar su estado a Cerrada/Finalizada.'
            )
            return redirect('detalle_y_donar', catastrofe_id=catastrofe.id)

    contexto.update({
        'catastrofe': catastrofe,
        'total_donaciones': catastrofe.donaciones.count(),
    })
    return render(request, 'donaciones/confirmar_eliminar_catastrofe.html', contexto)


# ==============================================================================
# CRITERIO 3: CRUD COMPLETO DE UBICACIONES (PROTEGIDO CONTRA ANÓNIMOS)
# ==============================================================================

def listar_ubicaciones(request):
    """
    Operación READ (Listado): Lista las ubicaciones territoriales y centros de acopio.
    REGLA DE NEGOCIO: Un usuario anónimo NO tiene acceso al listado general de
    centros de acopio ni a su gestión; es redirigido a `login` con `messages.warning`.
    """
    if not _esta_autenticado(request):
        messages.warning(
            request,
            'Acceso restringido: debes iniciar sesión para consultar el directorio y gestión de centros de acopio.'
        )
        return redirect(f"/login/?next={request.path}")

    contexto = _construir_contexto_comun(request)
    query = request.GET.get('q', '').strip()
    criterio = request.GET.get('criterio', 'todos')

    if query:
        request.session['ultimo_filtro'] = f"Ubicación ({criterio}): {query}"
        contexto['sesion_ultimo_filtro'] = request.session['ultimo_filtro']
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

    contexto.update({
        'ubicaciones': page_obj,
        'page_obj': page_obj,
        'total_registros': ubicaciones_qs.count(),
        'query': query,
        'q': query,
        'criterio': criterio,
    })
    return render(request, 'ubicaciones/lista.html', contexto)


def detalle_ubicacion(request, id):
    """
    Operación READ (Detalle individual): Muestra la ficha de una Ubicación y sus Centros.
    Protegida contra acceso anónimo (`messages.warning`).
    """
    if not _esta_autenticado(request):
        messages.warning(
            request,
            'Acceso restringido: debes iniciar sesión para consultar el detalle de centros de acopio.'
        )
        return redirect(f"/login/?next={request.path}")

    ubicacion = get_object_or_404(Ubicacion, id=id)

    request.session['ultima_ubicacion'] = f"{ubicacion.comuna}, {ubicacion.region}"
    request.session['ultima_ubicacion_id'] = ubicacion.id

    contexto = _construir_contexto_comun(request)
    centros = ubicacion.centros_acopio.select_related('coordinador').all()
    emergencias_zona = Catastrofe.objects.filter(
        Q(ubicacion_territorial=ubicacion)
        | Q(ubicacion__icontains=ubicacion.comuna)
        | Q(ubicacion__icontains=ubicacion.region)
    ).distinct()

    contexto.update({
        'ubicacion': ubicacion,
        'centros': centros,
        'emergencias_zona': emergencias_zona,
    })
    return render(request, 'ubicaciones/detalle.html', contexto)


@rol_requerido('ADMINISTRADOR', 'COORDINADOR')
def crear_ubicacion(request):
    """Operación CREATE: Registra una nueva ubicación territorial (`FormUbicacion`)."""
    contexto = _construir_contexto_comun(request, incrementar_visita=False)

    if request.method == 'POST':
        form = FormUbicacion(request.POST)
        if form.is_valid():
            try:
                nueva_ubicacion = form.save()
                request.session['ultima_ubicacion'] = f"{nueva_ubicacion.comuna}, {nueva_ubicacion.region}"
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
    else:
        form = FormUbicacion()

    contexto.update({
        'form': form,
        'titulo': 'Registrar Ubicación',
    })
    return render(request, 'ubicaciones/formulario.html', contexto)


@rol_requerido('ADMINISTRADOR', 'COORDINADOR')
def editar_ubicacion(request, id=None, pk=None):
    """Operación UPDATE: Modifica los datos de una ubicación existente."""
    ubicacion_id = id or pk
    ubicacion = get_object_or_404(Ubicacion, id=ubicacion_id)
    contexto = _construir_contexto_comun(request, incrementar_visita=False)

    if request.method == 'POST':
        form = FormUbicacion(request.POST, instance=ubicacion)
        if form.is_valid():
            try:
                ubicacion_actualizada = form.save()
                request.session['ultima_ubicacion'] = (
                    f"{ubicacion_actualizada.comuna}, {ubicacion_actualizada.region}"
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
    else:
        form = FormUbicacion(instance=ubicacion)

    contexto.update({
        'form': form,
        'titulo': 'Editar Ubicación',
        'ubicacion': ubicacion,
    })
    return render(request, 'ubicaciones/formulario.html', contexto)


@rol_requerido('ADMINISTRADOR', 'COORDINADOR')
def eliminar_ubicacion(request, id=None, pk=None):
    """
    Operación DELETE: Elimina una ubicación territorial previa confirmación.
    Captura `ProtectedError` e `IntegrityError` enviando notificación con `messages.warning`.
    """
    ubicacion_id = id or pk
    ubicacion = get_object_or_404(Ubicacion, id=ubicacion_id)

    if request.method == 'POST':
        nombre_ubicacion = f"{ubicacion.comuna}, {ubicacion.region}"
        try:
            ubicacion.delete()
            if request.session.get('ultima_ubicacion_id') == ubicacion_id:
                request.session.pop('ultima_ubicacion', None)
                request.session.pop('ultima_ubicacion_id', None)
            messages.success(request, f'Ubicación "{nombre_ubicacion}" eliminada correctamente.')
        except (IntegrityError, ProtectedError, DatabaseError):
            messages.warning(
                request,
                f'No se puede eliminar "{nombre_ubicacion}": la ubicación está siendo utilizada '
                f'por un centro de acopio activo o un evento de emergencia.'
            )
        return redirect('listar_ubicaciones')

    contexto = _construir_contexto_comun(request, incrementar_visita=False)
    contexto.update({
        'ubicacion': ubicacion,
        'centros_asociados': ubicacion.centros_acopio.count(),
        'emergencias_asociadas': ubicacion.catastrofes.count(),
    })
    return render(request, 'ubicaciones/confirmar_eliminar.html', contexto)


# ==============================================================================
# ALIAS Y VISTAS BASADAS EN CLASES CON MIXINS DE SEGURIDAD RBAC
# ==============================================================================

iniciar_sesion = login_view
cerrar_sesion = logout_view
lista_ubicaciones = listar_ubicaciones
panel_desbloqueo = panel_desbloqueo_view


class AutenticacionRequeridaMixin:
    """Mixin que exige sesión autenticada para consultar ubicaciones."""
    def dispatch(self, request, *args, **kwargs):
        if not _esta_autenticado(request):
            messages.warning(
                request,
                'Acceso restringido: debes iniciar sesión para consultar el directorio de ubicaciones.'
            )
            return redirect(f"/login/?next={request.path}")
        return super().dispatch(request, *args, **kwargs)


class RolGestorUbicacionMixin(AutenticacionRequeridaMixin):
    """
    Mixin RBAC que restringe la creación, edición y eliminación de Ubicaciones
    exclusivamente a los roles COORDINADOR y ADMINISTRADOR, bloqueando a DONANTE
    y TRANSPORTISTA.
    """
    roles_autorizados = ('ADMINISTRADOR', 'COORDINADOR')

    def dispatch(self, request, *args, **kwargs):
        if not _esta_autenticado(request):
            messages.warning(
                request,
                'Acceso restringido: debes iniciar sesión para acceder a este módulo.'
            )
            return redirect(f"/login/?next={request.path}")

        rol_actual = _obtener_rol_usuario(request)
        if rol_actual not in self.roles_autorizados and not request.user.is_superuser:
            messages.error(
                request,
                f'Permiso denegado: el rol {rol_actual} solo tiene permiso de lectura/consulta '
                f'y no puede crear, editar ni eliminar ubicaciones.'
            )
            return redirect('listar_ubicaciones')

        return super().dispatch(request, *args, **kwargs)


class UbicacionLista(AutenticacionRequeridaMixin, ListView):
    model = Ubicacion
    template_name = 'ubicaciones/lista.html'
    context_object_name = 'ubicaciones'


class UbicacionCrear(RolGestorUbicacionMixin, CreateView):
    model = Ubicacion
    form_class = FormUbicacion
    template_name = 'ubicaciones/formulario.html'
    success_url = reverse_lazy('listar_ubicaciones')


class UbicacionEditar(RolGestorUbicacionMixin, UpdateView):
    model = Ubicacion
    form_class = FormUbicacion
    template_name = 'ubicaciones/formulario.html'
    success_url = reverse_lazy('listar_ubicaciones')


class UbicacionEliminar(RolGestorUbicacionMixin, DeleteView):
    model = Ubicacion
    template_name = 'ubicaciones/confirmar_eliminar.html'
    success_url = reverse_lazy('listar_ubicaciones')
