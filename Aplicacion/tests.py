# Create your tests here.

from datetime import date, timedelta
from decimal import Decimal

from django.contrib.auth.models import Group, User
from django.db.models.deletion import ProtectedError
from django.test import Client, TestCase
from django.urls import reverse
from django.utils import timezone

from .forms import DonacionForm, FormularioRegistroDonante
from .models import (
    Catastrofe,
    CentroAcopio,
    Donacion,
    LoginSecurityAudit,
    Perfil,
    Rol,
    Ubicacion,
    Usuario,
)
from .views import _obtener_preferencias_perfil, _sincronizar_usuario_django

class HandRedIntegralTests(TestCase):
    def setUp(self):
        self.client = Client()

        self.rol_admin = Rol.objects.create(nombre='ADMINISTRADOR', descripcion='Admin')
        self.rol_coord = Rol.objects.create(nombre='COORDINADOR', descripcion='Gestor')
        self.rol_transp = Rol.objects.create(nombre='TRANSPORTISTA', descripcion='Logística')
        self.rol_donante = Rol.objects.create(nombre='DONANTE', descripcion='Donante')

        self.user_admin = User.objects.create_user(
            username='admin_test',
            email='admin@handred.cl',
            password='Password123!',
            is_staff=True,
            is_superuser=True,
        )
        Perfil.objects.create(user=self.user_admin, rol='ADMINISTRADOR', rut='11.222.333-4')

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

        self.user_transp = User.objects.create_user(
            username='transp_test',
            email='transp@handred.cl',
            password='Password123!'
        )
        Perfil.objects.create(user=self.user_transp, rol='TRANSPORTISTA', rut='15.555.666-7')

        self.user_donante = User.objects.create_user(
            username='donante_test',
            email='donante@handred.cl',
            password='Password123!'
        )
        Perfil.objects.create(user=self.user_donante, rol='DONANTE', rut='18.765.432-1')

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
        with self.assertRaises(ProtectedError):
            self.ubicacion.delete()

    def test_centro_usuario_y_consultas_administrativas(self):
        self.client.force_login(self.user_coord)
        response = self.client.get(reverse('detalle_ubicacion', args=[self.ubicacion.pk]))
        self.assertContains(response, 'Valentina Rojas (coord_test)')
        with self.assertRaises(ProtectedError):
            self.usuario_dom.delete()

        self.client.force_login(self.user_admin)
        response = self.client.get(reverse('admin:Aplicacion_centroacopio_changelist'), {'q': 'Valentina'})
        self.assertContains(response, self.centro.nombre)

    def test_sincronizacion_conserva_preferencias(self):
        perfil = self.user_coord.perfil
        perfil.preferencia_notificaciones = False
        perfil.save()
        usuario = _sincronizar_usuario_django(self.usuario_dom)
        usuario.perfil.refresh_from_db()
        self.assertFalse(usuario.perfil.preferencia_notificaciones)
        self.assertEqual(_obtener_preferencias_perfil(usuario_bd=self.usuario_dom), ('COORDINADOR', 'false'))

    def test_creacion_usuarios_privilegiados(self):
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
                })
                self.assertEqual(response.status_code, 302)
                usuario = Usuario.objects.select_related('rol').get(username=username)
                self.assertEqual(usuario.rol.nombre, rol)
                self.assertTrue(usuario.verificar_password('ClaveSegura2026!'))
                user = User.objects.get(username=username)
                self.assertEqual(user.perfil.rol, rol)
                self.assertEqual(user.perfil.organizacion, 'Red Solidaria')

    def test_registro_publico_exclusivo_donante(self):
        resp = self.client.post(reverse('registro'), {
            'username': 'nuevo_ciudadano',
            'nombres': 'Pedro',
            'apellidos': 'Gómez',
            'email': 'pedro.gomez@correo.cl',
            'rut': '19.111.222-9',
            'telefono': '+56 9 8765 4321',
            'password': 'Password2026!',
            'password_confirm': 'Password2026!',
            'rol': 'ADMINISTRADOR',
        })
        self.assertEqual(resp.status_code, 302)
        nuevo_user = User.objects.get(username='nuevo_ciudadano')
        self.assertFalse(nuevo_user.is_staff)
        self.assertFalse(nuevo_user.is_superuser)
        self.assertEqual(nuevo_user.perfil.rol, 'DONANTE')

    def test_bloqueo_anonimo_en_ubicaciones_y_donaciones(self):
        resp_lista = self.client.get(reverse('listar_ubicaciones'))
        self.assertEqual(resp_lista.status_code, 302)
        self.assertIn('/login/', resp_lista.url)

        resp_detalle_ub = self.client.get(reverse('detalle_ubicacion', args=[self.ubicacion.id]))
        self.assertEqual(resp_detalle_ub.status_code, 302)
        self.assertIn('/login/', resp_detalle_ub.url)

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
        self.client.login(username='donante_test', password='Password123!')
        resp_donante = self.client.post(reverse('crear_ubicacion'), {
            'region': 'Maule',
            'comuna': 'Talca',
        })
        self.assertEqual(resp_donante.status_code, 403)
        self.assertFalse(Ubicacion.objects.filter(comuna='Talca').exists())

        self.client.login(username='transp_test', password='Password123!')
        resp_transp = self.client.post(reverse('crear_ubicacion'), {
            'region': 'Maule',
            'comuna': 'Talca',
        })
        self.assertEqual(resp_transp.status_code, 403)
        self.assertFalse(Ubicacion.objects.filter(comuna='Talca').exists())

        self.client.login(username='coord_test', password='Password123!')
        resp_coord = self.client.post(reverse('crear_ubicacion'), {
            'region': 'Maule',
            'comuna': 'Talca',
        })
        self.assertEqual(resp_coord.status_code, 302)
        self.assertTrue(Ubicacion.objects.filter(region='Maule', comuna='Talca').exists())

    def test_rol_transportista_panel_logistica_y_despacho(self):
        self.client.login(username='donante_test', password='Password123!')
        resp_don = self.client.get(reverse('panel_logistica'))
        self.assertEqual(resp_don.status_code, 403)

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
        self.client.login(username='coord_test', password='Password123!')
        resp_coord = self.client.get(reverse('gestionar_usuarios_roles'))
        self.assertEqual(resp_coord.status_code, 403)

        self.client.login(username='admin_test', password='Password123!')
        resp_admin = self.client.get(reverse('gestionar_usuarios_roles'))
        self.assertEqual(resp_admin.status_code, 200)

    def test_sesiones_historial_y_flush_logout(self):
        self.client.login(username='donante_test', password='Password123!')

        self.client.get(reverse('detalle_ubicacion', args=[self.ubicacion.id]))
        self.assertEqual(self.client.session.get('ultima_ubicacion'), 'Viña del Mar, Valparaíso')

        self.client.get(reverse('detalle_y_donar', args=[self.catastrofe.id]))
        self.assertIn('Incendio Forestal Viña del Mar', self.client.session.get('ultima_catastrofe'))

        resp_get = self.client.get(reverse('logout'))
        self.assertEqual(resp_get.status_code, 405)
        self.assertIn('_auth_user_id', self.client.session)

        resp_post = self.client.post(reverse('logout'))
        self.assertEqual(resp_post.status_code, 302)
        self.assertIsNone(self.client.session.get('ultima_ubicacion'))
        self.assertNotIn('_auth_user_id', self.client.session)
        self.assertFalse(self.client.session.get('is_auth', False))

    def test_consentimiento_cookies_persistencia(self):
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
            self.assertTrue(form.is_valid(), f'Falló validación para teléfono válido {raw_tel}: {form.errors}')
            self.assertEqual(form.cleaned_data['telefono'], esperado_e164)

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
        self.client.login(username='donante_test', password='Password123!')
        resp_lista = self.client.get(reverse('listar_ubicaciones'))
        self.assertEqual(resp_lista.status_code, 200)
        html = resp_lista.content.decode('utf-8')
        self.assertNotIn(reverse('crear_ubicacion'), html)
        self.assertNotIn(reverse('editar_ubicacion', args=[self.ubicacion.id]), html)
        self.assertNotIn(reverse('eliminar_ubicacion', args=[self.ubicacion.id]), html)

        resp_edit = self.client.post(reverse('editar_ubicacion', args=[self.ubicacion.id]), {
            'region': 'Maule',
            'comuna': 'Talca',
        })
        self.assertEqual(resp_edit.status_code, 403)
        resp_del = self.client.post(reverse('eliminar_ubicacion', args=[self.ubicacion_libre.id]))
        self.assertEqual(resp_del.status_code, 403)
        self.assertTrue(Ubicacion.objects.filter(id=self.ubicacion_libre.id).exists())

    def test_sistema_antifuerza_bruta_escalonado_y_panel_desbloqueo(self):
        for _ in range(3):
            self.client.post(reverse('login'), {'username': 'donante_test', 'password': 'WrongPassword1!'})

        audit = LoginSecurityAudit.objects.get(username='donante_test')
        self.assertEqual(audit.intentos_fallidos, 3)
        self.assertEqual(audit.estado_bloqueo, 'TEMPORAL_20S')
        self.assertTrue(audit.esta_bloqueado_temporalmente())

        resp_durante_bloqueo = self.client.post(reverse('login'), {
            'username': 'donante_test',
            'password': 'Password123!',
        })
        self.assertEqual(resp_durante_bloqueo.status_code, 200)
        self.assertFalse(resp_durante_bloqueo.wsgi_request.user.is_authenticated)
        self.assertIn('segundos restantes', resp_durante_bloqueo.content.decode('utf-8'))

        audit.bloqueado_hasta = timezone.now() - timedelta(seconds=1)
        audit.save()
        audit.sincronizar_con_perfil_y_usuario()

        for _ in range(3):
            self.client.post(reverse('login'), {'username': 'donante_test', 'password': 'WrongPassword1!'})
        audit.refresh_from_db()
        self.assertEqual(audit.intentos_fallidos, 6)
        self.assertEqual(audit.estado_bloqueo, 'TEMPORAL_5M')
        self.assertGreater(audit.segundos_restantes(), 250)

        audit.bloqueado_hasta = timezone.now() - timedelta(seconds=1)
        audit.save()
        audit.sincronizar_con_perfil_y_usuario()

        for _ in range(3):
            self.client.post(reverse('login'), {'username': 'donante_test', 'password': 'WrongPassword1!'})
        audit.refresh_from_db()
        self.assertEqual(audit.intentos_fallidos, 9)
        self.assertEqual(audit.estado_bloqueo, 'TEMPORAL_30M')
        self.assertGreater(audit.segundos_restantes(), 1700)

        audit.bloqueado_hasta = timezone.now() - timedelta(seconds=1)
        audit.save()
        audit.sincronizar_con_perfil_y_usuario()

        for _ in range(3):
            self.client.post(reverse('login'), {'username': 'donante_test', 'password': 'WrongPassword1!'})
        audit.refresh_from_db()
        self.user_donante.refresh_from_db()
        self.assertEqual(audit.intentos_fallidos, 12)
        self.assertTrue(audit.is_banned)
        self.assertEqual(audit.estado_bloqueo, 'PERMANENTE')
        self.assertFalse(self.user_donante.is_active)

        self.client.login(username='coord_test', password='Password123!')
        resp_panel_coord = self.client.get(reverse('panel_desbloqueo'))
        self.assertEqual(resp_panel_coord.status_code, 403)

        self.client.login(username='admin_test', password='Password123!')
        resp_panel_admin = self.client.get(reverse('panel_desbloqueo'))
        self.assertEqual(resp_panel_admin.status_code, 200)
        self.assertIn('donante_test', resp_panel_admin.content.decode('utf-8'))
        self.assertIn('Baneado Permanentemente', resp_panel_admin.content.decode('utf-8'))

        resp_unban = self.client.post(reverse('desbloquear_usuario', args=[self.user_donante.id]))
        self.assertEqual(resp_unban.status_code, 302)

        audit.refresh_from_db()
        self.user_donante.refresh_from_db()
        self.assertEqual(audit.intentos_fallidos, 0)
        self.assertFalse(audit.is_banned)
        self.assertIsNone(audit.bloqueado_hasta)
        self.assertTrue(self.user_donante.is_active)

        self.client.logout()
        for _ in range(2):
            self.client.post(reverse('login'), {'username': 'donante_test', 'password': 'WrongPassword1!'})
        audit.refresh_from_db()
        self.assertEqual(audit.intentos_fallidos, 2)

        resp_ok = self.client.post(reverse('login'), {'username': 'donante_test', 'password': 'Password123!'})
        self.assertEqual(resp_ok.status_code, 302)
        audit.refresh_from_db()
        self.assertEqual(audit.intentos_fallidos, 0)

    def test_login_rechaza_sql_injection(self):
        payloads_sqli = ["' OR '1'='1", "admin' --"]
        total_inicial = LoginSecurityAudit.objects.count()

        for payload in payloads_sqli:
            with self.subTest(payload=payload):
                resp = self.client.post(reverse('login'), {
                    'username': payload,
                    'password': 'Password123!',
                })
                self.assertEqual(resp.status_code, 200)
                self.assertFalse(resp.wsgi_request.user.is_authenticated)
                self.assertFalse(LoginSecurityAudit.objects.filter(username=payload).exists())

        self.assertEqual(LoginSecurityAudit.objects.count(), total_inicial)

    def test_estado_sesion_cookies_solo_admin_y_sin_fuga(self):
        url_diag = reverse('estado_sesion_cookies')

        resp_anon = self.client.get(url_diag)
        self.assertIn(resp_anon.status_code, (302, 403))

        self.client.login(username='donante_test', password='Password123!')
        resp_donante = self.client.get(url_diag)
        self.assertIn(resp_donante.status_code, (302, 403))

        self.client.login(username='admin_test', password='Password123!')
        session_id_real = self.client.session.session_key
        csrf_secret = 'CsrfTokenSecretoDePrueba123'
        self.client.cookies['csrftoken'] = csrf_secret

        resp_admin = self.client.get(url_diag)
        self.assertEqual(resp_admin.status_code, 200)

        cuerpo = resp_admin.content.decode('utf-8')
        self.assertNotIn(session_id_real, cuerpo)
        self.assertNotIn(csrf_secret, cuerpo)

        datos = resp_admin.json()
        self.assertEqual(datos['servidor_request_session']['session_key'], {'presente': True})
        self.assertEqual(datos['cliente_request_cookies']['sessionid'], {'presente': True})
        self.assertEqual(datos['cliente_request_cookies']['csrftoken'], {'presente': True})

    def test_baneo_cierra_sesion_activa(self):
        resp_login = self.client.post(reverse('login'), {
            'username': 'donante_test',
            'password': 'Password123!',
        })
        self.assertEqual(resp_login.status_code, 302)
        self.assertTrue(self.client.session.get('is_auth'))

        resp_ok = self.client.get(reverse('listar_ubicaciones'))
        self.assertEqual(resp_ok.status_code, 200)

        self.user_donante.is_active = False
        self.user_donante.save(update_fields=['is_active'])

        session = self.client.session
        session['is_auth'] = True
        session.save()

        resp_bloqueado = self.client.get(reverse('listar_ubicaciones'))
        self.assertEqual(resp_bloqueado.status_code, 302)
        self.assertIn('/login/', resp_bloqueado.url)

    def test_portada_entrega_cookie_csrf_anonimo(self):
        resp = self.client.get(reverse('home'))
        self.assertEqual(resp.status_code, 200)
        self.assertIn('csrftoken', resp.cookies)
        self.assertTrue(resp.cookies['csrftoken'].value)

    def test_conteos_numericos_reales_en_plantillas(self):
        Donacion.objects.create(
            catastrofe=self.catastrofe,
            usuario_donante=self.user_donante,
            nombre_donante='Carlos Díaz',
            correo_donante='carlos@handred.cl',
            tipo='DINERO',
            monto_estimado=Decimal('15000.00'),
            detalle_o_monto='$15.000 CLP',
            estado='REGISTRADA',
        )

        self.client.login(username='admin_test', password='Password123!')

        resp_lista = self.client.get(reverse('listar_ubicaciones'))
        html_lista = resp_lista.content.decode('utf-8')
        self.assertEqual(resp_lista.status_code, 200)
        self.assertIn('2 registros', html_lista)
        self.assertNotIn('0 registros', html_lista)

        resp_lista_filtrada = self.client.get(reverse('listar_ubicaciones'), {'q': 'Viña'})
        html_lista_filtrada = resp_lista_filtrada.content.decode('utf-8')
        self.assertEqual(resp_lista_filtrada.status_code, 200)
        self.assertIn('1 resultado', html_lista_filtrada)

        resp_detalle = self.client.get(reverse('detalle_y_donar', args=[self.catastrofe.id]))
        html_detalle = resp_detalle.content.decode('utf-8')
        self.assertEqual(resp_detalle.status_code, 200)
        self.assertIn('Historial de Solidaridad Comunitaria (2 aportes)', html_detalle)
        self.assertNotIn('(0 aportes)', html_detalle)

    def test_cookies_preferencias_granulares_conservadas(self):
        resp = self.client.post(
            reverse('configurar_cookies_perfil'),
            {
                'consent': 'accepted',
                'preferences': 'true',
                'analytics': 'false',
            },
            HTTP_X_REQUESTED_WITH='XMLHttpRequest',
        )
        self.assertEqual(resp.status_code, 200)

        datos = resp.json()
        self.assertEqual(datos['status'], 'ok')
        self.assertEqual(datos['cookie_consent'], 'accepted')
        self.assertTrue(datos['preferences'])
        self.assertFalse(datos['analytics'])

        self.assertEqual(resp.cookies['cookie_consent'].value, 'accepted')
        self.assertEqual(resp.cookies['cookie_pref_enabled'].value, 'true')
        self.assertEqual(resp.cookies['cookie_analytics_enabled'].value, 'false')
        self.assertEqual(resp.cookies['lang'].value, 'es-cl')
        self.assertEqual(resp.cookies['handred_analytics'].value, '')

    def test_validacion_rut_modulo_11(self):
        datos_base = {
            'nombres': 'Carolina',
            'apellidos': 'Muñoz',
            'telefono': '+56912345678',
            'password': 'Password2026!',
            'password_confirm': 'Password2026!',
        }

        for idx, (rut_entrada, rut_esperado) in enumerate([
            ('19.111.222-9', '19111222-9'),
            ('20.000.003-k', '20000003-K'),
        ]):
            form_valido = FormularioRegistroDonante(data={
                **datos_base,
                'username': f'rut_valido_{idx}',
                'email': f'rut_valido_{idx}@handred.cl',
                'rut': rut_entrada,
            })
            self.assertTrue(form_valido.is_valid(), form_valido.errors)
            self.assertEqual(form_valido.cleaned_data['rut'], rut_esperado)

        for rut_invalido in ('19.111.222-3', '20.000.003-5'):
            form_invalido = FormularioRegistroDonante(data={
                **datos_base,
                'username': 'rut_invalido_u',
                'email': 'rut_invalido@handred.cl',
                'rut': rut_invalido,
            })
            self.assertFalse(form_invalido.is_valid())
            self.assertIn('rut', form_invalido.errors)

    def test_logistica_impide_retroceso_estado_y_filtra_operativos(self):
        CentroAcopio.objects.create(
            ubicacion=self.ubicacion_libre,
            coordinador=self.usuario_dom,
            nombre='Centro Cerrado Biobío',
            direccion='Av. Los Carrera 999',
            capacidad_maxima_m3=Decimal('300.00'),
            estado='CERRADO',
        )

        self.client.login(username='transp_test', password='Password123!')

        resp_verif = self.client.post(
            reverse('actualizar_estado_donacion', args=[self.donacion.id]),
            {'estado': 'VERIFICADA'},
        )
        self.assertEqual(resp_verif.status_code, 302)
        self.donacion.refresh_from_db()
        self.assertEqual(self.donacion.estado, 'VERIFICADA')

        resp_ruta = self.client.post(
            reverse('actualizar_estado_donacion', args=[self.donacion.id]),
            {'estado': 'EN_TRANSITO'},
        )
        self.assertEqual(resp_ruta.status_code, 302)
        self.donacion.refresh_from_db()
        self.assertEqual(self.donacion.estado, 'EN_TRANSITO')

        resp_retroceso = self.client.post(
            reverse('actualizar_estado_donacion', args=[self.donacion.id]),
            {'estado': 'REGISTRADA'},
            follow=True,
        )
        self.donacion.refresh_from_db()
        self.assertEqual(self.donacion.estado, 'EN_TRANSITO')
        mensajes = [str(m) for m in resp_retroceso.context['messages']]
        self.assertTrue(any('no puede retroceder' in m for m in mensajes), mensajes)

        resp_panel = self.client.get(reverse('panel_logistica'))
        self.assertEqual(resp_panel.status_code, 200)
        centros = list(resp_panel.context['centros_operativos'])
        self.assertIn(self.centro, centros)
        self.assertFalse(any(c.estado != 'OPERATIVO' for c in centros))
        self.assertNotIn('Centro Cerrado Biobío', resp_panel.content.decode('utf-8'))

    def test_dashboard_soporta_filtros_get(self):
        otra_catastrofe = Catastrofe.objects.create(
            titulo='Inundación Río Biobío',
            tipo='INUNDACION',
            ubicacion='Concepción',
            ubicacion_territorial=self.ubicacion_libre,
            descripcion='Desborde fluvial que requiere kits de higiene y agua potable.',
            activa=True,
            fecha_ocurrencia=date(2026, 3, 10),
        )

        self.client.login(username='donante_test', password='Password123!')

        resp_q = self.client.get(reverse('dashboard'), {'q': 'Inundación'})
        self.assertEqual(resp_q.status_code, 200)
        self.assertEqual(list(resp_q.context['catastrofes']), [otra_catastrofe])

        resp_tipo = self.client.get(reverse('dashboard'), {'tipo': 'INCENDIO'})
        self.assertEqual(resp_tipo.status_code, 200)
        self.assertEqual(list(resp_tipo.context['catastrofes']), [self.catastrofe])

    def test_vistas_publicas_principales(self):
        rutas_publicas = [
            reverse('home'),
            reverse('login'),
            reverse('registro'),
            reverse('detalle_y_donar', args=[self.catastrofe.id]),
        ]
        for ruta in rutas_publicas:
            with self.subTest(ruta=ruta):
                resp = self.client.get(ruta)
                self.assertEqual(resp.status_code, 200)

    def test_crud_emergencias_usuario_autorizado(self):
        self.client.login(username='donante_test', password='Password123!')
        resp_denegado = self.client.get(reverse('gestionar_emergencias'))
        self.assertEqual(resp_denegado.status_code, 403)

        self.client.login(username='coord_test', password='Password123!')
        resp_lista = self.client.get(reverse('gestionar_emergencias'))
        self.assertEqual(resp_lista.status_code, 200)
        self.assertContains(resp_lista, self.catastrofe.titulo)

        resp_crear = self.client.post(reverse('crear_emergencia'), {
            'titulo': 'Sismo Zona Central',
            'tipo': 'TERREMOTO',
            'ubicacion': 'Valparaíso, Valparaíso',
            'ubicacion_territorial': self.ubicacion.id,
            'descripcion': 'Sismo de mediana intensidad que requiere evaluación estructural y agua.',
            'imagen_url': 'https://images.unsplash.com/photo-1544620347-c4fd4a3d5957?auto=format&fit=crop&w=800&q=80',
            'fecha_ocurrencia': '2026-04-01',
            'activa': 'on',
        })
        self.assertEqual(resp_crear.status_code, 302)
        creada = Catastrofe.objects.get(titulo='Sismo Zona Central')

        resp_editar = self.client.post(reverse('editar_emergencia', args=[creada.id]), {
            'titulo': 'Sismo Zona Central Actualizado',
            'tipo': 'TERREMOTO',
            'ubicacion': 'Valparaíso, Valparaíso',
            'ubicacion_territorial': self.ubicacion.id,
            'descripcion': 'Actualización de emergencia con requerimiento prioritario de carpas.',
            'imagen_url': 'https://images.unsplash.com/photo-1544620347-c4fd4a3d5957?auto=format&fit=crop&w=800&q=80',
            'fecha_ocurrencia': '2026-04-01',
        })
        self.assertEqual(resp_editar.status_code, 302)
        creada.refresh_from_db()
        self.assertEqual(creada.titulo, 'Sismo Zona Central Actualizado')
        self.assertFalse(creada.activa)

        resp_coord_eliminar = self.client.post(reverse('eliminar_emergencia', args=[creada.id]))
        self.assertEqual(resp_coord_eliminar.status_code, 403)
        self.assertTrue(Catastrofe.objects.filter(id=creada.id).exists())

        self.client.login(username='admin_test', password='Password123!')
        resp_protegida = self.client.post(reverse('eliminar_emergencia', args=[self.catastrofe.id]))
        self.assertEqual(resp_protegida.status_code, 302)
        self.assertTrue(Catastrofe.objects.filter(id=self.catastrofe.id).exists())

        resp_eliminar = self.client.post(reverse('eliminar_emergencia', args=[creada.id]))
        self.assertEqual(resp_eliminar.status_code, 302)
        self.assertFalse(Catastrofe.objects.filter(id=creada.id).exists())

    def test_sincronizacion_roles_grupos_y_permisos_nativos(self):
        self.assertTrue(self.user_admin.groups.filter(name='ADMINISTRADOR').exists())
        self.assertTrue(self.user_coord.groups.filter(name='COORDINADOR').exists())
        self.assertTrue(self.user_transp.groups.filter(name='TRANSPORTISTA').exists())
        self.assertTrue(self.user_donante.groups.filter(name='DONANTE').exists())

        admin_no_super = User.objects.create_user(
            username='admin_grupo_test',
            email='admin_grupo@handred.cl',
            password='Password123!',
            is_staff=True,
            is_superuser=False,
        )
        Perfil.objects.create(user=admin_no_super, rol='ADMINISTRADOR', rut='14.222.333-5')
        self.assertTrue(admin_no_super.groups.filter(name='ADMINISTRADOR').exists())
        for perm in (
            'Aplicacion.add_catastrofe',
            'Aplicacion.change_catastrofe',
            'Aplicacion.delete_catastrofe',
            'Aplicacion.view_catastrofe',
            'Aplicacion.delete_ubicacion',
            'Aplicacion.change_rol',
            'Aplicacion.view_loginsecurityaudit',
            'auth.change_user',
        ):
            self.assertTrue(admin_no_super.has_perm(perm))

        for perm in (
            'Aplicacion.view_catastrofe',
            'Aplicacion.add_catastrofe',
            'Aplicacion.change_catastrofe',
            'Aplicacion.view_ubicacion',
            'Aplicacion.add_ubicacion',
            'Aplicacion.change_ubicacion',
            'Aplicacion.view_donacion',
            'Aplicacion.add_donacion',
            'Aplicacion.change_donacion',
        ):
            self.assertTrue(self.user_coord.has_perm(perm))
        for perm_denegado in (
            'Aplicacion.delete_catastrofe',
            'Aplicacion.delete_ubicacion',
            'Aplicacion.delete_donacion',
            'Aplicacion.change_rol',
        ):
            self.assertFalse(self.user_coord.has_perm(perm_denegado))

        for perm in (
            'Aplicacion.view_catastrofe',
            'Aplicacion.view_ubicacion',
            'Aplicacion.view_donacion',
            'Aplicacion.change_donacion',
        ):
            self.assertTrue(self.user_transp.has_perm(perm))
        for perm_denegado in (
            'Aplicacion.add_catastrofe',
            'Aplicacion.change_catastrofe',
            'Aplicacion.add_ubicacion',
            'Aplicacion.add_donacion',
            'Aplicacion.delete_catastrofe',
            'Aplicacion.change_rol',
        ):
            self.assertFalse(self.user_transp.has_perm(perm_denegado))

        for perm in (
            'Aplicacion.view_catastrofe',
            'Aplicacion.add_donacion',
            'Aplicacion.view_donacion',
        ):
            self.assertTrue(self.user_donante.has_perm(perm))
        for perm_denegado in (
            'Aplicacion.change_donacion',
            'Aplicacion.view_ubicacion',
            'Aplicacion.add_ubicacion',
            'Aplicacion.add_catastrofe',
            'Aplicacion.change_rol',
        ):
            self.assertFalse(self.user_donante.has_perm(perm_denegado))

        perfil_cambio = self.user_donante.perfil
        perfil_cambio.rol = 'COORDINADOR'
        perfil_cambio.save()
        self.user_donante.refresh_from_db()
        self.assertEqual(list(self.user_donante.groups.values_list('name', flat=True)), ['COORDINADOR'])
        self.assertTrue(self.user_donante.has_perm('Aplicacion.add_catastrofe'))
        self.assertFalse(self.user_donante.has_perm('Aplicacion.delete_catastrofe'))

    def test_sincronizacion_grupo_en_login_y_respuestas_403(self):
        self.user_transp.groups.clear()
        self.assertFalse(self.user_transp.has_perm('Aplicacion.change_donacion'))

        resp_login = self.client.post(reverse('login'), {
            'username': 'transp_test',
            'password': 'Password123!',
        })
        self.assertEqual(resp_login.status_code, 302)
        self.user_transp = User.objects.get(pk=self.user_transp.pk)
        self.assertTrue(self.user_transp.groups.filter(name='TRANSPORTISTA').exists())
        self.assertTrue(self.user_transp.has_perm('Aplicacion.change_donacion'))

        self.assertEqual(self.client.get(reverse('gestionar_emergencias')).status_code, 403)
        self.assertEqual(self.client.get(reverse('crear_emergencia')).status_code, 403)
        self.assertEqual(
            self.client.post(reverse('detalle_y_donar', args=[self.catastrofe.id]), {
                'nombre': 'Transportista',
                'correo': 'transp@handred.cl',
                'tipo': 'COMIDA',
                'detalle': 'Prueba permiso add_donacion',
            }).status_code,
            403,
        )

        self.client.login(username='coord_test', password='Password123!')
        self.assertEqual(
            self.client.post(reverse('eliminar_ubicacion', args=[self.ubicacion_libre.id])).status_code,
            403,
        )
        self.assertEqual(
            self.client.post(reverse('desbloquear_usuario', args=[self.user_donante.id])).status_code,
            403,
        )

        self.client.login(username='donante_test', password='Password123!')
        self.assertEqual(
            self.client.post(reverse('actualizar_estado_donacion', args=[self.donacion.id]), {'estado': 'ENTREGADA'}).status_code,
            403,
        )
        self.assertEqual(self.client.get(reverse('crear_catastrofe')).status_code, 403)

        usuario_sin_grupo = User.objects.create_user(
            username='sin_permisos',
            email='sin@handred.cl',
            password='Password123!',
        )
        self.assertEqual(Group.objects.filter(user=usuario_sin_grupo).count(), 0)
        self.client.force_login(usuario_sin_grupo)
        self.assertEqual(self.client.get(reverse('listar_ubicaciones')).status_code, 403)

    def test_validacion_estricta_donacion_form_y_create(self):
        casos_invalidos = [
            {
                'nombre_donante': 'Ana Soto',
                'correo_donante': 'ana@handred.cl',
                'tipo': 'COMIDA',
                'monto_estimado': '0',
                'detalle_o_monto': '10 litros de agua purificada',
            },
            {
                'nombre_donante': 'Ana Soto',
                'correo_donante': 'ana@handred.cl',
                'tipo': 'DINERO',
                'monto_estimado': '-5000',
                'detalle_o_monto': 'Transferencia solidaria',
            },
            {
                'nombre_donante': 'Ana Soto',
                'correo_donante': 'ana@handred.cl',
                'tipo': 'DINERO',
                'monto_estimado': 'texto_no_numerico',
                'detalle_o_monto': 'Aporte monetario directo',
            },
            {
                'nombre_donante': 'Ana Soto',
                'correo_donante': 'ana@handred.cl',
                'tipo': 'ROPA',
                'monto_estimado': '15000',
                'detalle_o_monto': '    ',
            },
            {
                'nombre_donante': 'Ana Soto',
                'correo_donante': 'ana@handred.cl',
                'tipo': 'OTRA_OPCION',
                'monto_estimado': '15000',
                'detalle_o_monto': '5 frazadas térmicas',
            },
        ]
        for payload in casos_invalidos:
            form_invalido = DonacionForm(data=payload)
            self.assertFalse(form_invalido.is_valid())

        self.client.login(username='donante_test', password='Password123!')
        total_inicial = Donacion.objects.count()

        resp_monto_cero = self.client.post(reverse('detalle_y_donar', args=[self.catastrofe.id]), {
            'nombre_donante': 'Ana Soto',
            'correo_donante': 'ana@handred.cl',
            'tipo': 'COMIDA',
            'monto_estimado': '0',
            'detalle_o_monto': '5 cajas de víveres básicos',
        })
        self.assertEqual(resp_monto_cero.status_code, 200)
        self.assertEqual(Donacion.objects.count(), total_inicial)
        self.assertIn('estrictamente mayor a cero', resp_monto_cero.content.decode('utf-8'))

        resp_detalle_vacio = self.client.post(reverse('detalle_y_donar', args=[self.catastrofe.id]), {
            'nombre_donante': 'Ana Soto',
            'correo_donante': 'ana@handred.cl',
            'tipo': 'ROPA',
            'monto_estimado': '12000',
            'detalle_o_monto': '   ',
        })
        self.assertEqual(resp_detalle_vacio.status_code, 200)
        self.assertEqual(Donacion.objects.count(), total_inicial)

        resp_valida = self.client.post(reverse('detalle_y_donar', args=[self.catastrofe.id]), {
            'nombre_donante': 'Ana Soto',
            'correo_donante': 'ana@handred.cl',
            'tipo': 'COMIDA',
            'monto_estimado': '22000',
            'detalle_o_monto': '8 cajas de alimentos y agua embotellada',
        })
        self.assertEqual(resp_valida.status_code, 302)
        self.assertEqual(Donacion.objects.count(), total_inicial + 1)
        nueva = Donacion.objects.order_by('-id').first()
        self.assertEqual(nueva.usuario_donante, self.user_donante)
        self.assertEqual(nueva.catastrofe, self.catastrofe)
        self.assertEqual(nueva.estado, 'REGISTRADA')
        self.assertEqual(nueva.monto_estimado, Decimal('22000.00'))

        self.catastrofe.activa = False
        self.catastrofe.save(update_fields=['activa'])
        resp_cerrada = self.client.post(reverse('detalle_y_donar', args=[self.catastrofe.id]), {
            'nombre_donante': 'Ana Soto',
            'correo_donante': 'ana@handred.cl',
            'tipo': 'COMIDA',
            'monto_estimado': '10000',
            'detalle_o_monto': 'Aporte tras cierre de campaña',
        })
        self.assertEqual(resp_cerrada.status_code, 302)
        self.assertEqual(Donacion.objects.count(), total_inicial + 1)

    def test_crud_mis_donaciones_editar_y_eliminar(self):
        resp_anon = self.client.get(reverse('mis_donaciones'))
        self.assertEqual(resp_anon.status_code, 302)
        self.assertIn('/login/', resp_anon.url)

        pendiente = Donacion.objects.create(
            catastrofe=self.catastrofe,
            usuario_donante=self.user_donante,
            nombre_donante='Donante Test',
            correo_donante='donante@handred.cl',
            tipo='ROPA',
            monto_estimado=Decimal('18000.00'),
            detalle_o_monto='4 frazadas y ropa de abrigo infantil',
            estado='REGISTRADA',
        )

        self.client.login(username='donante_test', password='Password123!')

        resp_home = self.client.get(reverse('home'))
        self.assertContains(resp_home, reverse('mis_donaciones'))
        self.assertContains(resp_home, 'Mis Donaciones')

        resp_lista = self.client.get(reverse('mis_donaciones'))
        self.assertEqual(resp_lista.status_code, 200)
        self.assertContains(resp_lista, pendiente.detalle_o_monto)
        self.assertContains(resp_lista, self.donacion.detalle_o_monto)
        self.assertEqual(list(resp_lista.context['donaciones']), [pendiente, self.donacion])

        resp_edit_get = self.client.get(reverse('editar_donacion', args=[pendiente.id]))
        self.assertEqual(resp_edit_get.status_code, 200)

        resp_edit_invalido = self.client.post(reverse('editar_donacion', args=[pendiente.id]), {
            'nombre_donante': 'Donante Test',
            'correo_donante': 'donante@handred.cl',
            'tipo': 'ROPA',
            'monto_estimado': '0',
            'detalle_o_monto': 'Detalle actualizado válido',
        })
        self.assertEqual(resp_edit_invalido.status_code, 200)
        pendiente.refresh_from_db()
        self.assertEqual(pendiente.monto_estimado, Decimal('18000.00'))

        resp_edit_ok = self.client.post(reverse('editar_donacion', args=[pendiente.id]), {
            'nombre_donante': 'Donante Solidario',
            'correo_donante': 'donante@handred.cl',
            'tipo': 'COMIDA',
            'monto_estimado': '32000',
            'detalle_o_monto': '12 cajas de víveres familiares',
        })
        self.assertEqual(resp_edit_ok.status_code, 302)
        pendiente.refresh_from_db()
        self.assertEqual(pendiente.nombre_donante, 'Donante Solidario')
        self.assertEqual(pendiente.tipo, 'COMIDA')
        self.assertEqual(pendiente.monto_estimado, Decimal('32000.00'))
        self.assertEqual(pendiente.detalle_o_monto, '12 cajas de víveres familiares')

        resp_edit_verificada = self.client.get(reverse('editar_donacion', args=[self.donacion.id]))
        self.assertEqual(resp_edit_verificada.status_code, 302)
        resp_del_verificada = self.client.post(reverse('eliminar_donacion', args=[self.donacion.id]))
        self.assertEqual(resp_del_verificada.status_code, 302)
        self.assertTrue(Donacion.objects.filter(id=self.donacion.id).exists())

        resp_del_get = self.client.get(reverse('eliminar_donacion', args=[pendiente.id]))
        self.assertEqual(resp_del_get.status_code, 405)

        otro_donante = User.objects.create_user(
            username='otro_donante_crud',
            email='otro_crud@handred.cl',
            password='Password123!'
        )
        Perfil.objects.create(user=otro_donante, rol='DONANTE', rut='19.111.222-3')

        self.client.login(username='otro_donante_crud', password='Password123!')
        self.assertEqual(self.client.get(reverse('editar_donacion', args=[pendiente.id])).status_code, 403)
        self.assertEqual(self.client.post(reverse('editar_donacion', args=[pendiente.id]), {
            'nombre_donante': 'Intruso',
            'correo_donante': 'intruso@handred.cl',
            'tipo': 'AGUA',
            'monto_estimado': '99000',
            'detalle_o_monto': 'Intento de modificación no autorizada',
        }).status_code, 403)
        self.assertEqual(self.client.post(reverse('eliminar_donacion', args=[pendiente.id])).status_code, 403)
        pendiente.refresh_from_db()
        self.assertEqual(pendiente.nombre_donante, 'Donante Solidario')
        self.assertTrue(Donacion.objects.filter(id=pendiente.id).exists())

        self.client.login(username='coord_test', password='Password123!')
        self.assertEqual(self.client.post(reverse('eliminar_donacion', args=[pendiente.id])).status_code, 403)
        self.assertTrue(Donacion.objects.filter(id=pendiente.id).exists())

        self.client.login(username='donante_test', password='Password123!')
        resp_del_ok = self.client.post(reverse('eliminar_donacion', args=[pendiente.id]))
        self.assertEqual(resp_del_ok.status_code, 302)
        self.assertFalse(Donacion.objects.filter(id=pendiente.id).exists())

    def test_blindaje_seguridad_302_403_405_y_anti_idor(self):
        rutas_protegidas = [
            reverse('dashboard'),
            reverse('estado_sesion_cookies'),
            reverse('gestionar_usuarios_roles'),
            reverse('cambiar_rol_usuario', args=[self.user_donante.id]),
            reverse('panel_desbloqueo'),
            reverse('desbloquear_usuario', args=[self.user_donante.id]),
            reverse('panel_logistica'),
            reverse('actualizar_estado_donacion', args=[self.donacion.id]),
            reverse('gestionar_emergencias'),
            reverse('crear_emergencia'),
            reverse('editar_emergencia', args=[self.catastrofe.id]),
            reverse('eliminar_emergencia', args=[self.catastrofe.id]),
            reverse('crear_catastrofe'),
            reverse('editar_catastrofe', args=[self.catastrofe.id]),
            reverse('eliminar_catastrofe', args=[self.catastrofe.id]),
            reverse('listar_ubicaciones'),
            reverse('detalle_ubicacion', args=[self.ubicacion.id]),
            reverse('crear_ubicacion'),
            reverse('editar_ubicacion', args=[self.ubicacion.id]),
            reverse('eliminar_ubicacion', args=[self.ubicacion.id]),
            reverse('mis_donaciones'),
            reverse('editar_donacion', args=[self.donacion.id]),
            reverse('eliminar_donacion', args=[self.donacion.id]),
        ]
        for url in rutas_protegidas:
            resp_anon = self.client.get(url)
            self.assertEqual(resp_anon.status_code, 302, f'Anonimo esperaba 302 en {url}')
            self.assertIn('/login/', resp_anon.url, f'Anonimo no redirigido a login en {url}')

        rutas_403_donante = [
            reverse('estado_sesion_cookies'),
            reverse('gestionar_usuarios_roles'),
            reverse('cambiar_rol_usuario', args=[self.user_donante.id]),
            reverse('panel_desbloqueo'),
            reverse('desbloquear_usuario', args=[self.user_donante.id]),
            reverse('panel_logistica'),
            reverse('actualizar_estado_donacion', args=[self.donacion.id]),
            reverse('gestionar_emergencias'),
            reverse('crear_emergencia'),
            reverse('editar_emergencia', args=[self.catastrofe.id]),
            reverse('eliminar_emergencia', args=[self.catastrofe.id]),
            reverse('crear_catastrofe'),
            reverse('editar_catastrofe', args=[self.catastrofe.id]),
            reverse('eliminar_catastrofe', args=[self.catastrofe.id]),
            reverse('crear_ubicacion'),
            reverse('editar_ubicacion', args=[self.ubicacion.id]),
            reverse('eliminar_ubicacion', args=[self.ubicacion.id]),
        ]
        self.client.login(username='donante_test', password='Password123!')
        for url in rutas_403_donante:
            resp_forb = self.client.get(url)
            self.assertEqual(resp_forb.status_code, 403, f'Donante esperaba 403 en {url}')

        sin_permisos = User.objects.create_user(
            username='sin_permisos_seg',
            email='sin_perm@handred.cl',
            password='Password123!'
        )
        self.client.login(username='sin_permisos_seg', password='Password123!')
        self.assertEqual(self.client.get(reverse('listar_ubicaciones')).status_code, 403)
        self.assertEqual(self.client.get(reverse('detalle_ubicacion', args=[self.ubicacion.id])).status_code, 403)
        sin_permisos.groups.clear()

        self.client.login(username='admin_test', password='Password123!')
        mutadores_post = [
            reverse('logout'),
            reverse('cambiar_rol_usuario', args=[self.user_donante.id]),
            reverse('desbloquear_usuario', args=[self.user_donante.id]),
            reverse('actualizar_estado_donacion', args=[self.donacion.id]),
            reverse('eliminar_emergencia', args=[self.catastrofe.id]),
            reverse('eliminar_catastrofe', args=[self.catastrofe.id]),
            reverse('eliminar_ubicacion', args=[self.ubicacion_libre.id]),
            reverse('eliminar_donacion', args=[self.donacion.id]),
        ]
        for url in mutadores_post:
            resp_get = self.client.get(url)
            self.assertEqual(resp_get.status_code, 405, f'GET debia devolver 405 en {url}')

        resp_detalle_admin = self.client.get(reverse('detalle_y_donar', args=[self.catastrofe.id]))
        self.assertEqual(resp_detalle_admin.status_code, 200)
        self.assertContains(resp_detalle_admin, f'action="{reverse("eliminar_catastrofe", args=[self.catastrofe.id])}"')
        self.assertNotContains(resp_detalle_admin, f'href="{reverse("eliminar_catastrofe", args=[self.catastrofe.id])}"')

        resp_rol_invalido = self.client.post(
            reverse('cambiar_rol_usuario', args=[self.user_donante.id]),
            {'rol': 'ROL_INEXISTENTE'}
        )
        self.assertEqual(resp_rol_invalido.status_code, 302)
        self.user_donante.perfil.refresh_from_db()
        self.assertEqual(self.user_donante.perfil.rol, 'DONANTE')

        resp_rol_ok = self.client.post(
            reverse('cambiar_rol_usuario', args=[self.user_donante.id]),
            {'rol': 'TRANSPORTISTA'}
        )
        self.assertEqual(resp_rol_ok.status_code, 302)
        self.user_donante.perfil.refresh_from_db()
        self.assertEqual(self.user_donante.perfil.rol, 'TRANSPORTISTA')
        self.assertTrue(self.user_donante.groups.filter(name='TRANSPORTISTA').exists())

        self.client.post(
            reverse('cambiar_rol_usuario', args=[self.user_donante.id]),
            {'rol': 'DONANTE'}
        )

        donacion_ajena = Donacion.objects.create(
            catastrofe=self.catastrofe,
            usuario_donante=self.user_donante,
            nombre_donante='Propietario Real',
            correo_donante='donante@handred.cl',
            tipo='AGUA',
            monto_estimado=Decimal('15000.00'),
            detalle_o_monto='Bidones de agua purificada sellados',
            estado='REGISTRADA',
        )

        otro_donante = User.objects.create_user(
            username='otro_donante_seg',
            email='otro_seg@handred.cl',
            password='Password123!'
        )
        Perfil.objects.create(user=otro_donante, rol='DONANTE', rut='20.333.444-5')

        self.client.login(username='otro_donante_seg', password='Password123!')
        self.assertEqual(self.client.get(reverse('editar_donacion', args=[donacion_ajena.id])).status_code, 403)
        self.assertEqual(self.client.post(reverse('editar_donacion', args=[donacion_ajena.id]), {
            'nombre_donante': 'Atacante',
            'correo_donante': 'atacante@handred.cl',
            'tipo': 'ROPA',
            'monto_estimado': '50000',
            'detalle_o_monto': 'Reemplazo malicioso de datos',
        }).status_code, 403)
        self.assertEqual(self.client.post(reverse('eliminar_donacion', args=[donacion_ajena.id])).status_code, 403)
        donacion_ajena.refresh_from_db()
        self.assertEqual(donacion_ajena.nombre_donante, 'Propietario Real')

        self.client.login(username='donante_test', password='Password123!')
        resp_post_verificada = self.client.post(reverse('editar_donacion', args=[self.donacion.id]), {
            'nombre_donante': 'Cambio Tardío',
            'correo_donante': 'donante@handred.cl',
            'tipo': 'AGUA',
            'monto_estimado': '99000',
            'detalle_o_monto': 'No debería actualizar una donación verificada',
        })
        self.assertEqual(resp_post_verificada.status_code, 302)
        self.donacion.refresh_from_db()
        self.assertEqual(self.donacion.nombre_donante, 'Ana Soto')

    def test_proteccion_csrf_estricta_post_sin_token(self):
        csrf_client = Client(enforce_csrf_checks=True)

        resp_login_sin_csrf = csrf_client.post(reverse('login'), {
            'username': 'donante_test',
            'password': 'Password123!',
        })
        self.assertEqual(resp_login_sin_csrf.status_code, 403)

        resp_reg_sin_csrf = csrf_client.post(reverse('registro'), {
            'username': 'csrf_test_user',
            'nombres': 'Laura',
            'apellidos': 'Mora',
            'email': 'laura@handred.cl',
            'password': 'SafePassword2026!',
            'password_confirm': 'SafePassword2026!',
        })
        self.assertEqual(resp_reg_sin_csrf.status_code, 403)

        csrf_client.force_login(self.user_donante)
        resp_donar_sin_csrf = csrf_client.post(
            reverse('detalle_y_donar', args=[self.catastrofe.id]),
            {
                'nombre_donante': 'Ana Soto',
                'correo_donante': 'ana@handred.cl',
                'tipo': 'COMIDA',
                'monto_estimado': '20000',
                'detalle_o_monto': 'Intento CSRF sin token',
            },
        )
        self.assertEqual(resp_donar_sin_csrf.status_code, 403)

    def test_autoescape_prevencion_xss_en_donaciones_y_busqueda(self):
        self.client.login(username='donante_test', password='Password123!')
        payload_xss = '<script>alert("XSS")</script> Kits de emergencia'

        resp_post = self.client.post(reverse('detalle_y_donar', args=[self.catastrofe.id]), {
            'nombre_donante': 'Ana <img src=x onerror=alert(1)>',
            'correo_donante': 'ana@handred.cl',
            'tipo': 'COMIDA',
            'monto_estimado': '18000',
            'detalle_o_monto': payload_xss,
        })
        self.assertEqual(resp_post.status_code, 302)

        resp_detalle = self.client.get(reverse('detalle_y_donar', args=[self.catastrofe.id]))
        self.assertEqual(resp_detalle.status_code, 200)
        html_detalle = resp_detalle.content.decode('utf-8')
        self.assertNotIn('<script>alert("XSS")</script>', html_detalle)
        self.assertNotIn('<img src=x onerror=alert(1)>', html_detalle)
        self.assertIn('&lt;script&gt;alert(&quot;XSS&quot;)&lt;/script&gt;', html_detalle)

        resp_busqueda = self.client.get(reverse('dashboard'), {'q': '<svg onload=alert(1)>'})
        self.assertEqual(resp_busqueda.status_code, 200)
        html_busqueda = resp_busqueda.content.decode('utf-8')
        self.assertNotIn('<svg onload=alert(1)>', html_busqueda)
        self.assertIn('&lt;svg onload=alert(1)&gt;', html_busqueda)

    def test_rechazo_contrasenas_debiles_comunes_y_numericas(self):
        claves_debiles = [
            '12345678',
            '9876543210',
            'password',
            'qwerty123',
            'donante_debil',
            'Short1!',
        ]
        for clave in claves_debiles:
            with self.subTest(clave=clave):
                form = FormularioRegistroDonante(data={
                    'username': 'donante_debil',
                    'nombres': 'Felipe',
                    'apellidos': 'Garrido',
                    'email': 'felipe@handred.cl',
                    'telefono': '+56912345678',
                    'password': clave,
                    'password_confirm': clave,
                })
                self.assertFalse(form.is_valid())
                self.assertIn('password', form.errors)

    def test_escudo_anti_dos_superadmin_cabecera_ip_y_healthcheck(self):
        resp_health = self.client.get(reverse('healthcheck'))
        self.assertEqual(resp_health.status_code, 200)
        self.assertEqual(resp_health.json()['status'], 'ok')
        self.assertEqual(resp_health.json()['database'], 'connected')
        self.assertEqual(self.client.post(reverse('healthcheck')).status_code, 405)

        resp_ip_malformada = self.client.post(
            reverse('login'),
            {'username': 'admin_test', 'password': 'WrongPassword1!'},
            HTTP_X_FORWARDED_FOR='A' * 85 + '\r\n|spoofed',
            REMOTE_ADDR='',
        )
        self.assertEqual(resp_ip_malformada.status_code, 200)
        audit = LoginSecurityAudit.objects.get(username='admin_test')
        self.assertEqual(audit.ip_address, '127.0.0.1')
        self.assertEqual(audit.intentos_fallidos, 1)

        for paso in range(2, 13):
            self.client.post(reverse('login'), {
                'username': 'admin_test',
                'password': 'WrongPassword1!',
            })
            if paso in (3, 6, 9):
                audit.refresh_from_db()
                audit.bloqueado_hasta = timezone.now() - timedelta(seconds=1)
                audit.save()
                audit.sincronizar_con_perfil_y_usuario()

        audit.refresh_from_db()
        self.user_admin.refresh_from_db()
        self.assertEqual(audit.intentos_fallidos, 12)
        self.assertFalse(audit.is_banned)
        self.assertEqual(audit.estado_bloqueo, 'TEMPORAL_30M')
        self.assertTrue(self.user_admin.is_active)
