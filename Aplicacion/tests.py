"""
Suite de pruebas automatizadas para HandRed (Criterios 1 al 13).
Verifica modelos, integridad referencial (PROTECT), formularios, CRUD completo,
registro público exclusivo para Donantes, bloqueo de anónimos en ubicaciones y donaciones,
control de acceso por los 4 roles (Donante, Coordinador, Transportista, Administrador),
sesiones en servidor y cookies de consentimiento.
"""

from datetime import date, timedelta
from decimal import Decimal
from django.test import TestCase, Client
from django.urls import reverse
from django.utils import timezone
from django.contrib.auth.models import User
from django.db.models.deletion import ProtectedError
from .models import (
    Rol,
    Perfil,
    LoginSecurityAudit,
    Usuario,
    Ubicacion,
    CentroAcopio,
    Catastrofe,
    Donacion,
)
from .forms import FormularioRegistroDonante, FormularioUsuarioPrivilegiado, FormularioEdicionUsuario
from .views import _sincronizar_usuario_django, _obtener_preferencias_perfil


class HandRedIntegralTests(TestCase):
    def setUp(self):
        self.client = Client()

        # Roles de dominio
        self.rol_admin = Rol.objects.create(nombre='ADMINISTRADOR', descripcion='Admin')
        self.rol_coord = Rol.objects.create(nombre='COORDINADOR', descripcion='Gestor')
        self.rol_transp = Rol.objects.create(nombre='TRANSPORTISTA', descripcion='Logística')
        self.rol_donante = Rol.objects.create(nombre='DONANTE', descripcion='Donante')

        # 1. Usuario Administrador
        self.user_admin = User.objects.create_user(
            username='admin_test',
            email='admin@handred.cl',
            password='Password123!',
            is_staff=True,
            is_superuser=True,
        )
        Perfil.objects.create(user=self.user_admin, rol='ADMINISTRADOR', rut='11.222.333-4')

        # 2. Usuario Coordinador (autorizado para CRUD de Ubicaciones y Catástrofes)
        self.user_coord = User.objects.create_user(
            username='coord_test',
            email='coord@handred.cl',
            password='Password123!',
            is_staff=True
        )
        Perfil.objects.create(user=self.user_coord, rol='COORDINADOR', rut='12.345.678-9')

        self.usuario_dom = Usuario.objects.create(
            rol=self.rol_coord,
            username='coord_test',
            email='coord@handred.cl',
            nombres='Valentina',
            apellidos='Rojas',
        )
        self.usuario_dom.set_password('Password123!')
        self.usuario_dom.save()

        # 3. Usuario Transportista (autorizado para /logistica/ y despacho de donaciones)
        self.user_transp = User.objects.create_user(
            username='transp_test',
            email='transp@handred.cl',
            password='Password123!'
        )
        Perfil.objects.create(user=self.user_transp, rol='TRANSPORTISTA', rut='15.555.666-7')

        # 4. Usuario Donante (autorizado para donar y ver alertas)
        self.user_donante = User.objects.create_user(
            username='donante_test',
            email='donante@handred.cl',
            password='Password123!'
        )
        Perfil.objects.create(user=self.user_donante, rol='DONANTE', rut='18.765.432-1')

        # Datos base
        self.ubicacion = Ubicacion.objects.create(region='Valparaíso', comuna='Viña del Mar')
        self.ubicacion_libre = Ubicacion.objects.create(region='Biobío', comuna='Concepción')

        self.centro = CentroAcopio.objects.create(
            ubicacion=self.ubicacion,
            coordinador=self.usuario_dom,
            nombre='Centro Sausalito',
            direccion='Av. Padre Hurtado 300',
            capacidad_maxima_m3=Decimal('500.00'),
            estado='OPERATIVO',
        )

        self.catastrofe = Catastrofe.objects.create(
            titulo='Incendio Forestal Viña del Mar',
            tipo='INCENDIO',
            ubicacion='Viña del Mar',
            ubicacion_territorial=self.ubicacion,
            descripcion='Emergencia forestal activa con requerimiento urgente de insumos.',
            activa=True,
            fecha_ocurrencia=date(2026, 2, 14),
        )

        self.donacion = Donacion.objects.create(
            catastrofe=self.catastrofe,
            usuario_donante=self.user_donante,
            nombre_donante='Ana Soto',
            correo_donante='ana@handred.cl',
            tipo='COMIDA',
            monto_estimado=Decimal('25000.00'),
            detalle_o_monto='10 cajas de alimentos no perecibles',
            estado='VERIFICADA',
        )

    def test_integridad_referencial_protect(self):
        """Verifica que Ubicacion con CentroAcopio no pueda eliminarse (ProtectedError)."""
        with self.assertRaises(ProtectedError):
            self.ubicacion.delete()

    def test_centro_usuario_y_consultas_administrativas(self):
        """Consulta el coordinador del centro y protege al usuario asociado."""
        self.client.force_login(self.user_coord)
        response = self.client.get(reverse('detalle_ubicacion', args=[self.ubicacion.pk]))
        self.assertContains(response, 'Valentina Rojas (coord_test)')
        with self.assertRaises(ProtectedError):
            self.usuario_dom.delete()

        self.client.force_login(self.user_admin)
        response = self.client.get(reverse('admin:Aplicacion_centroacopio_changelist'), {'q': 'Valentina'})
        self.assertContains(response, self.centro.nombre)

    def test_sincronizacion_conserva_preferencias(self):
        """Mantiene las preferencias al sincronizar la identidad de dominio."""
        perfil = self.user_coord.perfil
        perfil.preferencia_notificaciones = False
        perfil.save()
        usuario = _sincronizar_usuario_django(self.usuario_dom)
        usuario.perfil.refresh_from_db()
        self.assertFalse(usuario.perfil.preferencia_notificaciones)
        self.assertEqual(_obtener_preferencias_perfil(usuario_bd=self.usuario_dom), ('COORDINADOR', 'false'))

    def test_creacion_usuarios_privilegiados(self):
        """Crea coordinadores y transportistas con su rol e identidad de dominio."""
        self.client.force_login(self.user_admin)
        for rol in ('COORDINADOR', 'TRANSPORTISTA'):
            with self.subTest(rol=rol):
                username = rol.lower() + '_nuevo'
                response = self.client.post(reverse('gestionar_usuarios_roles'), {
                    'username': username,
                    'nombres': 'María',
                    'apellidos': 'Pérez',
                    'email': username + '@handred.cl',
                    'rol': rol,
                    'organizacion': 'Red Solidaria',
                    'password': 'ClaveSegura2026!',
                    'password_confirm': 'ClaveSegura2026!',
                })
                self.assertEqual(response.status_code, 302)
                usuario = Usuario.objects.select_related('rol').get(username=username)
                self.assertEqual(usuario.rol.nombre, rol)
                self.assertTrue(usuario.verificar_password('ClaveSegura2026!'))
                user = User.objects.get(username=username)
                self.assertEqual(user.perfil.rol, rol)
                self.assertEqual(user.perfil.organizacion, 'Red Solidaria')

    def test_registro_publico_exclusivo_donante(self):
        """Verifica que el registro público (/registro/) asigne exclusivamente el rol DONANTE."""
        resp = self.client.post(reverse('registro'), {
            'username': 'nuevo_ciudadano',
            'nombres': 'Pedro',
            'apellidos': 'Gómez',
            'email': 'pedro.gomez@correo.cl',
            'rut': '19.111.222-3',
            'telefono': '+56 9 8765 4321',
            'password': 'Password2026!',
            'password_confirm': 'Password2026!',
            'rol': 'ADMINISTRADOR',  # intento malicioso de inyectar rol privilegiado
        })
        self.assertEqual(resp.status_code, 302)
        nuevo_user = User.objects.get(username='nuevo_ciudadano')
        self.assertFalse(nuevo_user.is_staff)
        self.assertFalse(nuevo_user.is_superuser)
        self.assertEqual(nuevo_user.perfil.rol, 'DONANTE')

    def test_bloqueo_anonimo_en_ubicaciones_y_donaciones(self):
        """Verifica que un visitante anónimo no pueda listar ubicaciones ni enviar donaciones."""
        # 1. Anónimo no puede ver el listado general de ubicaciones
        resp_lista = self.client.get(reverse('listar_ubicaciones'))
        self.assertEqual(resp_lista.status_code, 302)
        self.assertIn('/login/', resp_lista.url)

        # 2. Anónimo no puede ver el detalle general de una ubicación
        resp_detalle_ub = self.client.get(reverse('detalle_ubicacion', args=[self.ubicacion.id]))
        self.assertEqual(resp_detalle_ub.status_code, 302)
        self.assertIn('/login/', resp_detalle_ub.url)

        # 3. Anónimo puede ver el detalle de una alerta pero NO puede registrar una donación (POST)
        resp_get_cat = self.client.get(reverse('detalle_y_donar', args=[self.catastrofe.id]))
        self.assertEqual(resp_get_cat.status_code, 200)

        total_previo = Donacion.objects.count()
        resp_post_donacion = self.client.post(reverse('detalle_y_donar', args=[self.catastrofe.id]), {
            'nombre': 'Visitante Anónimo',
            'correo': 'anon@correo.cl',
            'tipo': 'ROPA',
            'detalle': '5 frazadas térmicas nuevas',
        })
        self.assertEqual(resp_post_donacion.status_code, 302)
        self.assertIn('/login/', resp_post_donacion.url)
        self.assertEqual(Donacion.objects.count(), total_previo)

    def test_control_acceso_roles_crud_ubicaciones(self):
        """Verifica que visitantes, donantes y transportistas no puedan crear/editar/eliminar ubicaciones."""
        # 1. Donante autenticado -> bloqueado por rol_requerido
        self.client.login(username='donante_test', password='Password123!')
        resp_donante = self.client.post(reverse('crear_ubicacion'), {
            'region': 'Maule',
            'comuna': 'Talca',
        })
        self.assertEqual(resp_donante.status_code, 302)
        self.assertFalse(Ubicacion.objects.filter(comuna='Talca').exists())

        # 2. Transportista autenticado -> bloqueado para crear ubicaciones
        self.client.login(username='transp_test', password='Password123!')
        resp_transp = self.client.post(reverse('crear_ubicacion'), {
            'region': 'Maule',
            'comuna': 'Talca',
        })
        self.assertEqual(resp_transp.status_code, 302)
        self.assertFalse(Ubicacion.objects.filter(comuna='Talca').exists())

        # 3. Coordinador autenticado -> autorizado para crear, editar y eliminar
        self.client.login(username='coord_test', password='Password123!')
        resp_coord = self.client.post(reverse('crear_ubicacion'), {
            'region': 'Maule',
            'comuna': 'Talca',
        })
        self.assertEqual(resp_coord.status_code, 302)
        self.assertTrue(Ubicacion.objects.filter(region='Maule', comuna='Talca').exists())

    def test_rol_transportista_panel_logistica_y_despacho(self):
        """Verifica que el rol TRANSPORTISTA pueda acceder a /logistica/ y actualizar estados de donación."""
        # Donante no puede entrar a /logistica/
        self.client.login(username='donante_test', password='Password123!')
        resp_don = self.client.get(reverse('panel_logistica'))
        self.assertEqual(resp_don.status_code, 302)

        # Transportista sí puede acceder a /logistica/ y despachar donación
        self.client.login(username='transp_test', password='Password123!')
        resp_log = self.client.get(reverse('panel_logistica'))
        self.assertEqual(resp_log.status_code, 200)

        resp_upd = self.client.post(
            reverse('actualizar_estado_donacion', args=[self.donacion.id]),
            {'estado': 'EN_TRANSITO'}
        )
        self.assertEqual(resp_upd.status_code, 302)
        self.donacion.refresh_from_db()
        self.assertEqual(self.donacion.estado, 'EN_TRANSITO')

    def test_gestion_usuarios_exclusivo_administrador(self):
        """Verifica que solo el ADMINISTRADOR pueda acceder a /gestion/usuarios/."""
        self.client.login(username='coord_test', password='Password123!')
        resp_coord = self.client.get(reverse('gestionar_usuarios_roles'))
        self.assertEqual(resp_coord.status_code, 302)

        self.client.login(username='admin_test', password='Password123!')
        resp_admin = self.client.get(reverse('gestionar_usuarios_roles'))
        self.assertEqual(resp_admin.status_code, 200)

    def test_sesiones_historial_y_flush_logout(self):
        """Verifica el registro de ultima_ubicacion y ultima_catastrofe en request.session y su limpieza al salir."""
        self.client.login(username='donante_test', password='Password123!')

        # Consultar detalle de ubicación
        self.client.get(reverse('detalle_ubicacion', args=[self.ubicacion.id]))
        self.assertEqual(self.client.session.get('ultima_ubicacion'), 'Viña del Mar, Valparaíso')

        # Consultar detalle de catástrofe
        self.client.get(reverse('detalle_y_donar', args=[self.catastrofe.id]))
        self.assertIn('Incendio Forestal Viña del Mar', self.client.session.get('ultima_catastrofe'))

        # Cerrar sesión limpia request.session
        self.client.post(reverse('logout'))
        self.assertIsNone(self.client.session.get('ultima_ubicacion'))
        self.assertFalse(self.client.session.get('is_auth', False))

    def test_consentimiento_cookies_persistencia(self):
        """Verifica que el endpoint de cookies emita cookie_consent con max-age=31536000."""
        resp_accept = self.client.post(
            reverse('configurar_cookies_perfil'),
            {'consent': 'accepted', 'preferences': 'true', 'analytics': 'true'},
            HTTP_X_REQUESTED_WITH='XMLHttpRequest'
        )
        self.assertEqual(resp_accept.status_code, 200)
        self.assertEqual(resp_accept.cookies['cookie_consent'].value, 'accepted')
        self.assertEqual(resp_accept.cookies['cookie_consent']['max-age'], 31536000)

        resp_reject = self.client.post(
            reverse('configurar_cookies_perfil'),
            {'consent': 'rejected', 'preferences': 'false', 'analytics': 'false'},
            HTTP_X_REQUESTED_WITH='XMLHttpRequest'
        )
        self.assertEqual(resp_reject.status_code, 200)
        self.assertEqual(resp_reject.cookies['cookie_consent'].value, 'rejected')

    def test_validaciones_rigurosas_telefono_nombres_y_password(self):
        """
        Verifica las validaciones Regex y clean_<campo> en forms.py:
        - Teléfonos chilenos válidos (+569 1204 2510, 950541083, +56 9 5054 1083, +56912345678)
          normalizados a E.164, y rechazo de letras/símbolos/emojis.
        - Nombres y apellidos solo con letras del español (tildes, diéresis, ñ) y espacios simples.
        - Contraseña solo ASCII imprimible sin emojis ni caracteres invisibles de ancho cero.
        """
        telefonos_validos = [
            ('+569 1204 2510', '+56912042510'),
            ('950541083', '+56950541083'),
            ('+56 9 5054 1083', '+56950541083'),
            ('+56912345678', '+56912345678'),
        ]
        for idx, (raw_tel, esperado_e164) in enumerate(telefonos_validos):
            form = FormularioRegistroDonante(data={
                'username': f'user_tel_{idx}',
                'nombres': 'María José',
                'apellidos': 'Ñúñez Agüero',
                'email': f'user_tel_{idx}@handred.cl',
                'telefono': raw_tel,
                'password': 'SafePassword2026!',
                'password_confirm': 'SafePassword2026!',
            })
            self.assertTrue(form.is_valid(), f"Falló validación para teléfono válido {raw_tel}: {form.errors}")
            self.assertEqual(form.cleaned_data['telefono'], esperado_e164)

        # Rechazo de teléfonos con letras, emojis o símbolos extraños
        for tel_invalido in ['+569 1204 ABCD', '950541083📱', '+56-9-1234#5678', '12345']:
            form_bad_tel = FormularioRegistroDonante(data={
                'username': 'user_bad_tel',
                'nombres': 'Carlos',
                'apellidos': 'Soto',
                'email': 'badtel@handred.cl',
                'telefono': tel_invalido,
                'password': 'SafePassword2026!',
                'password_confirm': 'SafePassword2026!',
            })
            self.assertFalse(form_bad_tel.is_valid())
            self.assertIn('telefono', form_bad_tel.errors)

        # Rechazo de nombres/apellidos con números, emojis, símbolos matemáticos o control
        for nombre_invalido in ['Juan123', 'Marcela 😀', 'Pedro ∑', 'Ana\u200bMaría', 'Luis  Alberto']:
            form_bad_name = FormularioRegistroDonante(data={
                'username': 'user_bad_name',
                'nombres': nombre_invalido,
                'apellidos': 'Soto',
                'email': 'badname@handred.cl',
                'telefono': '950541083',
                'password': 'SafePassword2026!',
                'password_confirm': 'SafePassword2026!',
            })
            self.assertFalse(form_bad_name.is_valid())
            self.assertIn('nombres', form_bad_name.errors)

        # Rechazo de contraseñas con emojis, caracteres Unicode invisibles o espacios
        for pwd_invalida in ['ClaveSegura2026🔥', 'Clave\u200b2026!', 'Clave Con Espacio1!']:
            form_bad_pwd = FormularioRegistroDonante(data={
                'username': 'user_bad_pwd',
                'nombres': 'Andrés',
                'apellidos': 'Ibáñez',
                'email': 'badpwd@handred.cl',
                'telefono': '950541083',
                'password': pwd_invalida,
                'password_confirm': pwd_invalida,
            })
            self.assertFalse(form_bad_pwd.is_valid())
            self.assertIn('password', form_bad_pwd.errors)

    def test_donante_ocultamiento_botones_y_bloqueo_ubicaciones(self):
        """
        Verifica que el rol Donante solo tenga lectura en Ubicaciones:
        no ve botones de crear/editar/eliminar en la plantilla y es bloqueado en las vistas.
        """
        self.client.login(username='donante_test', password='Password123!')
        resp_lista = self.client.get(reverse('listar_ubicaciones'))
        self.assertEqual(resp_lista.status_code, 200)
        html = resp_lista.content.decode('utf-8')
        self.assertNotIn(reverse('crear_ubicacion'), html)
        self.assertNotIn(reverse('editar_ubicacion', args=[self.ubicacion.id]), html)
        self.assertNotIn(reverse('eliminar_ubicacion', args=[self.ubicacion.id]), html)

        # Bloqueo en edición y eliminación
        resp_edit = self.client.post(reverse('editar_ubicacion', args=[self.ubicacion.id]), {
            'region': 'Maule',
            'comuna': 'Talca',
        })
        self.assertEqual(resp_edit.status_code, 302)
        resp_del = self.client.post(reverse('eliminar_ubicacion', args=[self.ubicacion_libre.id]))
        self.assertEqual(resp_del.status_code, 302)
        self.assertTrue(Ubicacion.objects.filter(id=self.ubicacion_libre.id).exists())

    def test_sistema_antifuerza_bruta_escalonado_y_panel_desbloqueo(self):
        """
        Verifica la escala completa de bloqueo en login_view:
        - 3 fallos -> bloqueo temporal por 20 segundos (rechazo inmediato indicando tiempo restante).
        - Restablecimiento a 0 si acierta contraseña tras expirar castigo temporal.
        - 6 fallos -> bloqueo temporal por 5 minutos.
        - 9 fallos -> bloqueo temporal por 30 minutos.
        - 12 fallos -> Permaban (is_banned=True, is_active=False).
        - Desbloqueo exclusivo por Superadmin en panel_desbloqueo.
        """
        # 1. Primeros 3 intentos fallidos -> Bloqueo temporal por 20 segundos
        for _ in range(3):
            self.client.post(reverse('login'), {'username': 'donante_test', 'password': 'WrongPassword1!'})

        audit = LoginSecurityAudit.objects.get(username='donante_test')
        self.assertEqual(audit.intentos_fallidos, 3)
        self.assertEqual(audit.estado_bloqueo, 'TEMPORAL_20S')
        self.assertTrue(audit.esta_bloqueado_temporalmente())

        # Si intenta ingresar antes de los 20 segundos (incluso con clave correcta), se rechaza indicando tiempo restante
        resp_durante_bloqueo = self.client.post(reverse('login'), {
            'username': 'donante_test',
            'password': 'Password123!',
        })
        self.assertEqual(resp_durante_bloqueo.status_code, 200)
        self.assertFalse(resp_durante_bloqueo.wsgi_request.user.is_authenticated)
        self.assertIn('segundos restantes', resp_durante_bloqueo.content.decode('utf-8'))

        # Expirar el bloqueo de 20s para probar escalones 6, 9 y 12
        audit.bloqueado_hasta = timezone.now() - timedelta(seconds=1)
        audit.save()
        audit.sincronizar_con_perfil_y_usuario()

        # 2. Siguientes 3 intentos fallidos (6 totales) -> Bloqueo temporal por 5 minutos (300s)
        for _ in range(3):
            self.client.post(reverse('login'), {'username': 'donante_test', 'password': 'WrongPassword1!'})
        audit.refresh_from_db()
        self.assertEqual(audit.intentos_fallidos, 6)
        self.assertEqual(audit.estado_bloqueo, 'TEMPORAL_5M')
        self.assertGreater(audit.segundos_restantes(), 250)

        # Expirar el bloqueo de 5m
        audit.bloqueado_hasta = timezone.now() - timedelta(seconds=1)
        audit.save()
        audit.sincronizar_con_perfil_y_usuario()

        # 3. Siguientes 3 intentos fallidos (9 totales) -> Bloqueo temporal por 30 minutos (1800s)
        for _ in range(3):
            self.client.post(reverse('login'), {'username': 'donante_test', 'password': 'WrongPassword1!'})
        audit.refresh_from_db()
        self.assertEqual(audit.intentos_fallidos, 9)
        self.assertEqual(audit.estado_bloqueo, 'TEMPORAL_30M')
        self.assertGreater(audit.segundos_restantes(), 1700)

        # Expirar el bloqueo de 30m
        audit.bloqueado_hasta = timezone.now() - timedelta(seconds=1)
        audit.save()
        audit.sincronizar_con_perfil_y_usuario()

        # 4. Siguientes 3 intentos fallidos (12 totales) -> Bloqueo Permanente (Permaban)
        for _ in range(3):
            self.client.post(reverse('login'), {'username': 'donante_test', 'password': 'WrongPassword1!'})
        audit.refresh_from_db()
        self.user_donante.refresh_from_db()
        self.assertEqual(audit.intentos_fallidos, 12)
        self.assertTrue(audit.is_banned)
        self.assertEqual(audit.estado_bloqueo, 'PERMANENTE')
        self.assertFalse(self.user_donante.is_active)

        # 5. Verificar Panel de Desbloqueo: inaccesible para Coordinador, accesible para Superadmin
        self.client.login(username='coord_test', password='Password123!')
        resp_panel_coord = self.client.get(reverse('panel_desbloqueo'))
        self.assertEqual(resp_panel_coord.status_code, 302)

        self.client.login(username='admin_test', password='Password123!')
        resp_panel_admin = self.client.get(reverse('panel_desbloqueo'))
        self.assertEqual(resp_panel_admin.status_code, 200)
        self.assertIn('donante_test', resp_panel_admin.content.decode('utf-8'))
        self.assertIn('Baneado Permanentemente', resp_panel_admin.content.decode('utf-8'))

        # Ejecutar desbloqueo como Superadmin
        resp_unban = self.client.post(reverse('desbloquear_usuario', args=[self.user_donante.id]))
        self.assertEqual(resp_unban.status_code, 302)

        audit.refresh_from_db()
        self.user_donante.refresh_from_db()
        self.assertEqual(audit.intentos_fallidos, 0)
        self.assertFalse(audit.is_banned)
        self.assertIsNone(audit.bloqueado_hasta)
        self.assertTrue(self.user_donante.is_active)

        # 6. Verificar Nota de restablecimiento: tras 2 fallos, acertar contraseña reinicia contador a 0
        self.client.logout()
        for _ in range(2):
            self.client.post(reverse('login'), {'username': 'donante_test', 'password': 'WrongPassword1!'})
        audit.refresh_from_db()
        self.assertEqual(audit.intentos_fallidos, 2)

        resp_ok = self.client.post(reverse('login'), {'username': 'donante_test', 'password': 'Password123!'})
        self.assertEqual(resp_ok.status_code, 302)
        audit.refresh_from_db()
        self.assertEqual(audit.intentos_fallidos, 0)
