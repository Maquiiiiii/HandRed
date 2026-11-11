"""
Comando de gestión (`python manage.py cargar_datos_demo`) para poblar la base
de datos MySQL `handred` con:
- Grupos y permisos nativos de Django Auth (`Administrador`, `Gestor de Centro`, `Donante`).
- Usuarios de prueba para cada rol (`admin_handred`, `coord_valpo`, `donante_ana`).
- Ubicaciones territoriales, Centros de Acopio, Catástrofes (ODS 11 y 13) y Donaciones.
"""

from datetime import date
from decimal import Decimal
from django.core.management.base import BaseCommand
from django.contrib.auth.models import User, Group, Permission
from django.contrib.contenttypes.models import ContentType
from Aplicacion.models import (
    Rol,
    Perfil,
    Usuario,
    Ubicacion,
    CentroAcopio,
    Catastrofe,
    Donacion,
)


class Command(BaseCommand):
    help = "Puebla la base de datos MySQL con usuarios, roles, grupos, ubicaciones, centros y catástrofes de demostración."

    def handle(self, *args, **options):
        self.stdout.write(self.style.MIGRATE_HEADING("=== Inicializando datos demostrativos HandRed (ODS 11 y 13) ==="))

        # 1. Crear Roles de dominio
        roles_data = [
            ('ADMINISTRADOR', 'Control total del sistema, usuarios y configuración.'),
            ('COORDINADOR', 'Gestión de centros de acopio, ubicaciones y campañas de emergencia.'),
            ('DONANTE', 'Consulta de alertas y registro de aportes solidarios.'),
            ('TRANSPORTISTA', 'Coordinación de despacho y rutas logísticas.'),
        ]
        roles_map = {}
        for codigo, desc in roles_data:
            rol_obj, _ = Rol.objects.update_or_create(
                nombre=codigo,
                defaults={'descripcion': desc}
            )
            roles_map[codigo] = rol_obj

        # 2. Configurar Grupos y Permisos nativos de Django Auth
        grp_admin, _ = Group.objects.get_or_create(name='Administrador')
        grp_gestor, _ = Group.objects.get_or_create(name='Gestor de Centro')
        grp_transp, _ = Group.objects.get_or_create(name='Transportista')
        grp_donante, _ = Group.objects.get_or_create(name='Donante')

        ct_ubicacion = ContentType.objects.get_for_model(Ubicacion)
        ct_centro = ContentType.objects.get_for_model(CentroAcopio)
        ct_catastrofe = ContentType.objects.get_for_model(Catastrofe)
        ct_donacion = ContentType.objects.get_for_model(Donacion)

        permisos_gestor = Permission.objects.filter(
            content_type__in=[ct_ubicacion, ct_centro, ct_catastrofe, ct_donacion]
        )
        grp_gestor.permissions.set(permisos_gestor)
        grp_admin.permissions.set(Permission.objects.all())

        permisos_transp = Permission.objects.filter(
            content_type__in=[ct_ubicacion, ct_centro, ct_catastrofe, ct_donacion],
            codename__startswith='view_'
        ) | Permission.objects.filter(content_type=ct_donacion, codename='change_donacion')
        grp_transp.permissions.set(permisos_transp)

        permisos_donante = Permission.objects.filter(
            content_type__in=[ct_ubicacion, ct_catastrofe, ct_donacion],
            codename__startswith='view_'
        ) | Permission.objects.filter(content_type=ct_donacion, codename='add_donacion')
        grp_donante.permissions.set(permisos_donante)

        # 3. Crear Usuarios de demostración (Django Auth + Dominio)
        clave_demo = 'HandRed2026!'

        # 3.1 Superusuario / Administrador: admin_handred
        u_admin, _ = User.objects.update_or_create(
            username='admin_handred',
            defaults={
                'email': 'admin@handred.cl',
                'first_name': 'Carlos',
                'last_name': 'Mendoza (Admin)',
                'is_staff': True,
                'is_superuser': True,
                'is_active': True,
            }
        )
        u_admin.set_password(clave_demo)
        u_admin.save()
        u_admin.groups.add(grp_admin)
        Perfil.objects.update_or_create(
            user=u_admin,
            defaults={
                'rol': 'ADMINISTRADOR',
                'rut': '15.234.567-8',
                'telefono': '+56 9 9123 4567',
                'organizacion': 'Dirección Nacional HandRed',
                'preferencia_notificaciones': True,
            }
        )

        # 3.2 Coordinador / Gestor de Centro: coord_valpo
        u_coord, _ = User.objects.update_or_create(
            username='coord_valpo',
            defaults={
                'email': 'coordinacion@handred.cl',
                'first_name': 'Valentina',
                'last_name': 'Rojas',
                'is_staff': True,
                'is_superuser': False,
                'is_active': True,
            }
        )
        u_coord.set_password(clave_demo)
        u_coord.save()
        u_coord.groups.add(grp_gestor)
        Perfil.objects.update_or_create(
            user=u_coord,
            defaults={
                'rol': 'COORDINADOR',
                'rut': '17.654.321-K',
                'telefono': '+56 9 8234 5678',
                'organizacion': 'Red Municipal de Acopio Valparaíso',
                'preferencia_notificaciones': True,
            }
        )

        usuario_dom_coord, _ = Usuario.objects.update_or_create(
            username='coord_valpo',
            defaults={
                'rol': roles_map['COORDINADOR'],
                'email': 'coordinacion@handred.cl',
                'nombres': 'Valentina',
                'apellidos': 'Rojas',
                'telefono': '+56 9 8234 5678',
                'activo': True,
            }
        )
        usuario_dom_coord.set_password(clave_demo)
        usuario_dom_coord.save()

        # 3.3 Donante / Voluntario: donante_ana
        u_donante, _ = User.objects.update_or_create(
            username='donante_ana',
            defaults={
                'email': 'ana.soto@correo.cl',
                'first_name': 'Ana',
                'last_name': 'Soto',
                'is_staff': False,
                'is_superuser': False,
                'is_active': True,
            }
        )
        u_donante.set_password(clave_demo)
        u_donante.save()
        u_donante.groups.add(grp_donante)
        Perfil.objects.update_or_create(
            user=u_donante,
            defaults={
                'rol': 'DONANTE',
                'rut': '19.876.543-2',
                'telefono': '+56 9 7345 6789',
                'organizacion': 'Ciudadanía Solidaria',
                'preferencia_notificaciones': True,
            }
        )

        usuario_dom_donante, _ = Usuario.objects.update_or_create(
            username='donante_ana',
            defaults={
                'rol': roles_map['DONANTE'],
                'email': 'ana.soto@correo.cl',
                'nombres': 'Ana',
                'apellidos': 'Soto',
                'telefono': '+56 9 7345 6789',
                'activo': True,
            }
        )
        usuario_dom_donante.set_password(clave_demo)
        usuario_dom_donante.save()

        # 3.4 Transportista / Despacho Logístico: transportista_leo
        u_transp, _ = User.objects.update_or_create(
            username='transportista_leo',
            defaults={
                'email': 'logistica@handred.cl',
                'first_name': 'Leonardo',
                'last_name': 'Vargas (Logística)',
                'is_staff': False,
                'is_superuser': False,
                'is_active': True,
            }
        )
        u_transp.set_password(clave_demo)
        u_transp.save()
        u_transp.groups.add(grp_transp)
        Perfil.objects.update_or_create(
            user=u_transp,
            defaults={
                'rol': 'TRANSPORTISTA',
                'rut': '16.432.198-5',
                'telefono': '+56 9 6543 2109',
                'organizacion': 'Flota Solidaria Ruta Sur · Camión 3/4',
                'preferencia_notificaciones': True,
            }
        )

        usuario_dom_transp, _ = Usuario.objects.update_or_create(
            username='transportista_leo',
            defaults={
                'rol': roles_map['TRANSPORTISTA'],
                'email': 'logistica@handred.cl',
                'nombres': 'Leonardo',
                'apellidos': 'Vargas',
                'telefono': '+56 9 6543 2109',
                'activo': True,
            }
        )
        usuario_dom_transp.set_password(clave_demo)
        usuario_dom_transp.save()

        # 4. Crear Ubicaciones Territoriales (algunas con Centros de Acopio para probar PROTECT y otras libres para eliminar)
        ubicaciones_demo = [
            ('Valparaíso', 'Viña del Mar'),
            ('Valparaíso', 'Valparaíso'),
            ('Valparaíso', 'Quilpué'),
            ('Biobío', 'Concepción'),
            ('Biobío', 'Talcahuano'),
            ('Metropolitana de Santiago', 'Santiago'),
            ('Metropolitana de Santiago', 'Puente Alto'),
            ('Maule', 'Constitución'),
            ('La Araucanía', 'Temuco'),
            ('Los Lagos', 'Puerto Montt'),
        ]
        ubic_map = {}
        for region, comuna in ubicaciones_demo:
            ub, _ = Ubicacion.objects.get_or_create(region=region, comuna=comuna)
            ubic_map[(region, comuna)] = ub

        # 5. Crear Centros de Acopio vinculados (garantiza demostración de ProtectedError en Viña del Mar, Valparaíso y Concepción)
        centros_demo = [
            (
                ubic_map[('Valparaíso', 'Viña del Mar')],
                'Centro de Acopio Gimnasio Polideportivo Sausalito',
                'Av. Padre Hurtado 300, Viña del Mar',
                Decimal('850.00'),
                'OPERATIVO',
            ),
            (
                ubic_map[('Valparaíso', 'Valparaíso')],
                'Centro Logístico Municipal Puerto Solidario',
                'Av. Errázuriz 1100, Valparaíso',
                Decimal('1200.00'),
                'OPERATIVO',
            ),
            (
                ubic_map[('Biobío', 'Concepción')],
                'Centro Regional de Resiliencia Biobío',
                'Av. Collao 1500, Concepción',
                Decimal('950.00'),
                'OPERATIVO',
            ),
        ]
        for ub, nombre, direccion, cap, estado in centros_demo:
            CentroAcopio.objects.update_or_create(
                nombre=nombre,
                defaults={
                    'ubicacion': ub,
                    'coordinador': usuario_dom_coord,
                    'direccion': direccion,
                    'capacidad_maxima_m3': cap,
                    'estado': estado,
                }
            )

        # 6. Crear Catástrofes y Alertas (ODS 11 y ODS 13)
        catastrofes_demo = [
            {
                'titulo': 'Incendio Forestal Interfase Viña del Mar y Quilpué',
                'tipo': 'INCENDIO',
                'ubicacion': 'Viña del Mar, Valparaíso',
                'ubicacion_territorial': ubic_map[('Valparaíso', 'Viña del Mar')],
                'descripcion': (
                    'Emergencia forestal activa en sectores periurbanos. Se requiere con urgencia '
                    'agua embotellada, alimentos no perecibles, kits de higiene y herramientas de '
                    'despeje para familias damnificadas.'
                ),
                'imagen_url': 'https://images.unsplash.com/photo-1542281286-9e0a16bb7366?auto=format&fit=crop&w=900&q=80',
                'activa': True,
                'fecha_ocurrencia': date(2026, 2, 14),
            },
            {
                'titulo': 'Inundación por Sistema Frontal en Cuenca del Biobío',
                'tipo': 'INUNDACION',
                'ubicacion': 'Concepción, Biobío',
                'ubicacion_territorial': ubic_map[('Biobío', 'Concepción')],
                'descripcion': (
                    'Desborde de cauces fluviales por precipitaciones extremas (ODS 13). '
                    'Los albergues comunales solicitan frazadas térmicas, ropa de abrigo seca '
                    'y raciones alimenticias para 450 familias.'
                ),
                'imagen_url': 'https://images.unsplash.com/photo-1547683905-f686c993aae5?auto=format&fit=crop&w=900&q=80',
                'activa': True,
                'fecha_ocurrencia': date(2026, 6, 21),
            },
            {
                'titulo': 'Sismo Mayor y Rehabilitación Costera en Constitución',
                'tipo': 'TERREMOTO',
                'ubicacion': 'Constitución, Maule',
                'ubicacion_territorial': ubic_map[('Maule', 'Constitución')],
                'descripcion': (
                    'Operativo de reconstrucción comunitaria (ODS 11) tras movimiento telúrico '
                    'costero. Campaña finalizada tras completar el 100% de los suministros.'
                ),
                'imagen_url': 'https://images.unsplash.com/photo-1544620347-c4fd4a3d5957?auto=format&fit=crop&w=900&q=80',
                'activa': False,
                'fecha_ocurrencia': date(2026, 1, 10),
            },
        ]

        catastrofes_creadas = []
        for item in catastrofes_demo:
            cat, _ = Catastrofe.objects.update_or_create(
                titulo=item['titulo'],
                defaults=item
            )
            catastrofes_creadas.append(cat)

        # 7. Crear Donaciones de ejemplo
        if catastrofes_creadas:
            Donacion.objects.get_or_create(
                catastrofe=catastrofes_creadas[0],
                nombre_donante='Ana Soto',
                correo_donante='ana.soto@correo.cl',
                tipo='COMIDA',
                defaults={
                    'usuario_donante': u_donante,
                    'monto_estimado': Decimal('45000.00'),
                    'detalle_o_monto': '15 cajas de leche, 20 kg de arroz y 40 litros de agua mineral',
                    'estado': 'VERIFICADA',
                }
            )
            Donacion.objects.get_or_create(
                catastrofe=catastrofes_creadas[0],
                nombre_donante='Agrupación Vecinal Miraflores',
                correo_donante='contacto@mirafloressolidario.cl',
                tipo='ROPA',
                defaults={
                    'monto_estimado': Decimal('120000.00'),
                    'detalle_o_monto': '30 frazadas térmicas nuevas y kits de abrigo infantil',
                    'estado': 'EN_TRANSITO',
                }
            )
            Donacion.objects.get_or_create(
                catastrofe=catastrofes_creadas[1],
                nombre_donante='Fundación Horizonte Austral',
                correo_donante='aportes@horizonteaustral.cl',
                tipo='DINERO',
                defaults={
                    'monto_estimado': Decimal('250000.00'),
                    'detalle_o_monto': '$250.000 CLP para adquisición de insumos médicos y calefacción',
                    'estado': 'VERIFICADA',
                }
            )

        self.stdout.write(self.style.SUCCESS("¡Datos demostrativos cargados exitosamente!"))
        self.stdout.write(self.style.SUCCESS("Credenciales listas para la defensa:"))
        self.stdout.write("  1. Administrador (Superuser):   admin_handred     / HandRed2026!")
        self.stdout.write("  2. Coordinador (Gestor CRUD):   coord_valpo       / HandRed2026!")
        self.stdout.write("  3. Transportista (Logística):   transportista_leo / HandRed2026!")
        self.stdout.write("  4. Donante (Solo aportes):      donante_ana       / HandRed2026!")
