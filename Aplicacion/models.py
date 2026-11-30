# Create your models here.

from datetime import timedelta
from decimal import Decimal
import math
import re

from django.contrib.auth.hashers import check_password, identify_hasher, make_password
from django.contrib.auth.models import Group, Permission, User
from django.contrib.contenttypes.models import ContentType
from django.core.validators import MaxValueValidator, MinValueValidator, RegexValidator
from django.db import models
from django.utils import timezone

PERMISOS_POR_ROL = {
    'ADMINISTRADOR': None,
    'COORDINADOR': (
        'view_catastrofe',
        'add_catastrofe',
        'change_catastrofe',
        'view_ubicacion',
        'add_ubicacion',
        'change_ubicacion',
        'ver_ubicacion',
        'view_centroacopio',
        'add_centroacopio',
        'change_centroacopio',
        'view_donacion',
        'add_donacion',
        'change_donacion',
    ),
    'TRANSPORTISTA': (
        'view_catastrofe',
        'view_ubicacion',
        'ver_ubicacion',
        'view_centroacopio',
        'view_donacion',
        'change_donacion',
    ),
    'DONANTE': (
        'view_catastrofe',
        'add_donacion',
        'view_donacion',
        'ver_ubicacion',
    ),
}

def sincronizar_rol_con_grupo(rol_nombre):
    nombre = str(rol_nombre or 'DONANTE').strip().upper()
    if nombre not in PERMISOS_POR_ROL:
        nombre = 'DONANTE'
    grupo, _ = Group.objects.get_or_create(name=nombre)
    tipos_app = ContentType.objects.filter(app_label='Aplicacion')
    if nombre == 'ADMINISTRADOR':
        tipos_auth = ContentType.objects.filter(app_label='auth', model__in=('user', 'group'))
        permisos = Permission.objects.filter(
            models.Q(content_type__in=tipos_app) | models.Q(content_type__in=tipos_auth)
        )
    else:
        codenames = PERMISOS_POR_ROL[nombre]
        permisos = Permission.objects.filter(content_type__in=tipos_app, codename__in=codenames)
    grupo.permissions.set(permisos)
    return grupo

def sincronizar_usuario_con_grupo(user, rol_nombre=None):
    if user is None or not getattr(user, 'pk', None):
        return None
    if not rol_nombre:
        if hasattr(user, 'perfil') and user.perfil and user.perfil.rol:
            rol_nombre = user.perfil.rol
        elif user.is_superuser:
            rol_nombre = 'ADMINISTRADOR'
        elif user.is_staff:
            rol_nombre = 'COORDINADOR'
        else:
            rol_nombre = 'DONANTE'
    grupo = sincronizar_rol_con_grupo(rol_nombre)
    user.groups.set([grupo])
    # Limpiar caché de permisos en memoria para aplicar cambios al instante
    for attr_cache in ('_perm_cache', '_group_perm_cache', '_user_perm_cache'):
        if hasattr(user, attr_cache):
            delattr(user, attr_cache)
    return grupo

validador_rut = RegexValidator(
    regex=r'^[0-9]{1,2}\.?[0-9]{3}\.?[0-9]{3}-?[0-9kK]{1}$',
    message='Ingrese un RUT válido (ejemplo: 12.345.678-9 o 12345678-K).'
)

validador_telefono = RegexValidator(
    regex=r'^(?:\+?56 *)?[2-9](?: *[0-9]){8}$',
    message=(
        'Ingrese un número telefónico chileno válido (ejemplos: +569 1204 2510, '
        '950541083, +56 9 5054 1083, +56912345678). No se permiten letras, símbolos ni emojis.'
    )
)

validador_nombre_espanol = RegexValidator(
    regex=r'^[A-Za-zÁÉÍÓÚáéíóúÑñÜü]+(?: [A-Za-zÁÉÍÓÚáéíóúÑñÜü]+)*$',
    message=(
        'Solo se admiten caracteres alfabéticos del español (incluyendo tildes, diéresis y ñ) '
        'y espacios simples. Se rechazan números, símbolos, iconos, emojis o caracteres de control.'
    )
)

validador_password_ascii = RegexValidator(
    regex=r'^[A-Za-z0-9@$!%*?&._\-#^+=~/:;,<>(){}\[\]|\\\'\"`]+$',
    message=(
        'La contraseña solo puede contener caracteres ASCII imprimibles estándar '
        '(alfanuméricos y símbolos como @$!%*?&._-). Se prohíben emojis, espacios y caracteres Unicode invisibles.'
    )
)

def normalizar_telefono_chileno(valor):
    if not valor:
        return valor
    limpio = re.sub(r'\s+', '', str(valor).strip())
    if not limpio:
        return ''
    if limpio.startswith('+56') and len(limpio) == 12 and limpio[1:].isdigit():
        return limpio
    if limpio.startswith('56') and len(limpio) == 11 and limpio.isdigit():
        return f'+{limpio}'
    if len(limpio) == 9 and limpio.isdigit():
        return f'+56{limpio}'
    return limpio

class Rol(models.Model):
    ROL_CHOICES = [
        ('ADMINISTRADOR', 'Administrador / Superadmin'),
        ('COORDINADOR', 'Coordinador / Gestor de Centro'),
        ('TRANSPORTISTA', 'Transportista Logístico'),
        ('DONANTE', 'Donante / Voluntario'),
    ]

    id = models.AutoField(primary_key=True)
    nombre = models.CharField(
        max_length=50,
        unique=True,
        choices=ROL_CHOICES,
        verbose_name='Nombre del Rol'
    )
    descripcion = models.TextField(blank=True, null=True, verbose_name='Descripción del Rol')

    class Meta:
        db_table = 'roles'
        verbose_name = 'Rol del Sistema'
        verbose_name_plural = 'Roles del Sistema'
        ordering = ['nombre']

    def save(self, *args, **kwargs):
        super().save(*args, **kwargs)
        sincronizar_rol_con_grupo(self.nombre)

    def __str__(self):
        return self.get_nombre_display()

class Perfil(models.Model):
    ROL_PERFIL_CHOICES = [
        ('ADMINISTRADOR', 'Administrador / Superadmin'),
        ('COORDINADOR', 'Coordinador / Gestor de Centro'),
        ('TRANSPORTISTA', 'Transportista Logístico'),
        ('DONANTE', 'Donante / Voluntario'),
    ]

    user = models.OneToOneField(
        User,
        on_delete=models.CASCADE,
        related_name='perfil',
        verbose_name='Usuario Django Auth'
    )
    rol = models.CharField(
        max_length=30,
        choices=ROL_PERFIL_CHOICES,
        default='DONANTE',
        verbose_name='Rol de Acceso'
    )
    rut = models.CharField(
        max_length=20,
        blank=True,
        null=True,
        validators=[validador_rut],
        verbose_name='RUT'
    )
    telefono = models.CharField(
        max_length=20,
        blank=True,
        null=True,
        validators=[validador_telefono],
        verbose_name='Teléfono de Contacto'
    )
    organizacion = models.CharField(
        max_length=150,
        blank=True,
        null=True,
        verbose_name='Organización o Entidad'
    )
    preferencia_notificaciones = models.BooleanField(
        default=True,
        verbose_name='Recibir Alertas de Emergencia'
    )

    intentos_fallidos = models.PositiveIntegerField(
        default=0,
        verbose_name='Intentos Fallidos Acumulados'
    )
    ultimo_intento_fallido = models.DateTimeField(
        blank=True,
        null=True,
        verbose_name='Fecha/Hora del Último Fallo'
    )
    bloqueado_hasta = models.DateTimeField(
        blank=True,
        null=True,
        verbose_name='Expiración de Castigo Temporal'
    )
    is_banned = models.BooleanField(
        default=False,
        verbose_name='¿Bloqueo Permanente (Permaban)?'
    )
    ip_ultimo_intento = models.GenericIPAddressField(
        blank=True,
        null=True,
        verbose_name='Última IP Registrada'
    )
    fecha_actualizacion = models.DateTimeField(
        auto_now=True,
        verbose_name='Última Actualización'
    )

    class Meta:
        db_table = 'aplicacion_perfil'
        verbose_name = 'Perfil de Usuario (Django Auth)'
        verbose_name_plural = 'Perfiles de Usuarios (Django Auth)'
        ordering = ['user__username']

    def save(self, *args, **kwargs):
        if self.telefono:
            self.telefono = normalizar_telefono_chileno(self.telefono)
        super().save(*args, **kwargs)
        update_fields = kwargs.get('update_fields')
        if self.user_id and (
            update_fields is None
            or 'rol' in update_fields
            or not self.user.groups.filter(name=self.rol).exists()
        ):
            sincronizar_usuario_con_grupo(self.user, self.rol)

    def esta_bloqueado_temporalmente(self):
        if self.is_banned:
            return False
        return bool(self.bloqueado_hasta and self.bloqueado_hasta > timezone.now())

    def segundos_restantes_bloqueo(self):
        if not self.esta_bloqueado_temporalmente():
            return 0
        restante = (self.bloqueado_hasta - timezone.now()).total_seconds()
        return max(0, int(math.ceil(restante)))

    def tiempo_restante_formateado(self):
        seg = self.segundos_restantes_bloqueo()
        if seg <= 0:
            return '0 s'
        if seg < 60:
            return f'{seg} s'
        minutos = seg // 60
        segundos = seg % 60
        if segundos > 0:
            return f'{minutos} min {segundos} s'
        return f'{minutos} min'

    def obtener_estado_seguridad(self):
        if self.is_banned or not self.user.is_active:
            return 'Baneado Permanentemente'
        if self.esta_bloqueado_temporalmente():
            return f'Bloqueado temporalmente: restan {self.tiempo_restante_formateado()}'
        if self.intentos_fallidos > 0:
            return f'Observación ({self.intentos_fallidos} fallo(s) acumulado(s))'
        return 'Activo / Sin bloqueos'

    def __str__(self):
        return f'{self.user.username} ({self.get_rol_display()})'

class LoginSecurityAudit(models.Model):
    ESTADO_CHOICES = [
        ('NORMAL', 'Normal / Sin Bloqueo'),
        ('TEMPORAL_20S', 'Bloqueo Temporal (20 segundos)'),
        ('TEMPORAL_5M', 'Bloqueo Temporal (5 minutos)'),
        ('TEMPORAL_30M', 'Bloqueo Temporal (30 minutos)'),
        ('PERMANENTE', 'Baneado Permanentemente (Permaban)'),
    ]

    user = models.OneToOneField(
        User,
        on_delete=models.CASCADE,
        null=True,
        blank=True,
        related_name='login_audit',
        verbose_name='Usuario Django Auth'
    )
    username = models.CharField(
        max_length=150,
        unique=True,
        db_index=True,
        verbose_name='Nombre de Usuario'
    )
    ip_address = models.GenericIPAddressField(
        null=True,
        blank=True,
        verbose_name='Dirección IP del Último Intento'
    )
    intentos_fallidos = models.PositiveIntegerField(
        default=0,
        verbose_name='Intentos Fallidos Acumulados'
    )
    ultimo_fallo = models.DateTimeField(
        null=True,
        blank=True,
        verbose_name='Fecha/Hora del Último Fallo'
    )
    estado_bloqueo = models.CharField(
        max_length=20,
        choices=ESTADO_CHOICES,
        default='NORMAL',
        verbose_name='Estado de Bloqueo'
    )
    bloqueado_hasta = models.DateTimeField(
        null=True,
        blank=True,
        verbose_name='Expiración del Castigo Temporal'
    )
    is_banned = models.BooleanField(
        default=False,
        verbose_name='¿Baneado Permanentemente?'
    )

    class Meta:
        db_table = 'aplicacion_login_security_audit'
        verbose_name = 'Auditoría de Seguridad y Bloqueo Login'
        verbose_name_plural = 'Auditorías de Seguridad y Bloqueos Login'
        ordering = ['-ultimo_fallo', '-intentos_fallidos']

    def __str__(self):
        return f'{self.username} - {self.intentos_fallidos} fallos ({self.get_estado_bloqueo_display()})'

    def esta_bloqueado_temporalmente(self, ahora=None):
        if self.is_banned or self.estado_bloqueo == 'PERMANENTE':
            return False
        ahora = ahora or timezone.now()
        return bool(self.bloqueado_hasta and self.bloqueado_hasta > ahora)

    def segundos_restantes(self, ahora=None):
        ahora = ahora or timezone.now()
        if not self.esta_bloqueado_temporalmente(ahora=ahora):
            return 0
        delta = (self.bloqueado_hasta - ahora).total_seconds()
        return max(0, int(math.ceil(delta)))

    def tiempo_restante_legible(self, ahora=None):
        seg = self.segundos_restantes(ahora=ahora)
        if seg <= 0:
            return '0 segundos'
        if seg < 60:
            sufijo = 's' if seg != 1 else ''
            return f'{seg} segundo{sufijo}'
        minutos = seg // 60
        segundos = seg % 60
        if segundos > 0:
            return f'{minutos} min {segundos} s'
        return f'{minutos} min'

    def estado_actual_detallado(self, ahora=None):
        ahora = ahora or timezone.now()
        if self.is_banned or self.estado_bloqueo == 'PERMANENTE' or (self.user and not self.user.is_active and self.intentos_fallidos >= 12):
            return 'Baneado Permanentemente'
        if self.esta_bloqueado_temporalmente(ahora=ahora):
            return f'Bloqueado temporalmente: restan {self.tiempo_restante_legible(ahora=ahora)}'
        if self.intentos_fallidos > 0:
            return f'Sanción temporal expirada ({self.intentos_fallidos} fallos acumulados)'
        return 'Activo / Normal'

    def sincronizar_con_perfil_y_usuario(self):
        if self.user:
            perfil, _ = Perfil.objects.get_or_create(
                user=self.user,
                defaults={'rol': 'ADMINISTRADOR' if self.user.is_superuser else 'DONANTE'}
            )
            perfil.intentos_fallidos = self.intentos_fallidos
            perfil.ultimo_intento_fallido = self.ultimo_fallo
            perfil.bloqueado_hasta = self.bloqueado_hasta
            perfil.is_banned = self.is_banned
            perfil.ip_ultimo_intento = self.ip_address
            perfil.save(update_fields=[
                'intentos_fallidos',
                'ultimo_intento_fallido',
                'bloqueado_hasta',
                'is_banned',
                'ip_ultimo_intento',
                'fecha_actualizacion',
            ])
            if self.is_banned and self.user.is_active:
                self.user.is_active = False
                self.user.save(update_fields=['is_active'])
                Usuario.objects.filter(username__iexact=self.user.username).update(activo=False)

    def registrar_intento_fallido(self, ip_address=None, ahora=None):
        ahora = ahora or timezone.now()
        self.intentos_fallidos += 1
        self.ultimo_fallo = ahora
        if ip_address:
            self.ip_address = ip_address

        es_ultimo_superadmin = bool(
            self.user
            and self.user.is_superuser
            and self.user.is_active
            and not User.objects.filter(is_superuser=True, is_active=True).exclude(pk=self.user.pk).exists()
        )

        if self.intentos_fallidos >= 12:
            if es_ultimo_superadmin:
                # Protección de Disponibilidad (ISO/IEC 27000): evita DoS permanente sobre el último Superadmin
                self.is_banned = False
                self.estado_bloqueo = 'TEMPORAL_30M'
                self.bloqueado_hasta = ahora + timedelta(minutes=30)
            else:
                self.is_banned = True
                self.estado_bloqueo = 'PERMANENTE'
                self.bloqueado_hasta = None
        elif self.intentos_fallidos == 9:
            self.estado_bloqueo = 'TEMPORAL_30M'
            self.bloqueado_hasta = ahora + timedelta(minutes=30)
        elif self.intentos_fallidos == 6:
            self.estado_bloqueo = 'TEMPORAL_5M'
            self.bloqueado_hasta = ahora + timedelta(minutes=5)
        elif self.intentos_fallidos == 3:
            self.estado_bloqueo = 'TEMPORAL_20S'
            self.bloqueado_hasta = ahora + timedelta(seconds=20)
        else:
            self.bloqueado_hasta = None
            if not self.is_banned:
                self.estado_bloqueo = 'NORMAL'

        self.save()
        self.sincronizar_con_perfil_y_usuario()
        return self.intentos_fallidos

    def restablecer(self):
        self.intentos_fallidos = 0
        self.ultimo_fallo = None
        self.bloqueado_hasta = None
        self.is_banned = False
        self.estado_bloqueo = 'NORMAL'
        self.save()

        if self.user:
            if not self.user.is_active:
                self.user.is_active = True
                self.user.save(update_fields=['is_active'])
            Usuario.objects.filter(username__iexact=self.user.username).update(activo=True)
            if hasattr(self.user, 'perfil') and self.user.perfil:
                self.user.perfil.intentos_fallidos = 0
                self.user.perfil.ultimo_intento_fallido = None
                self.user.perfil.bloqueado_hasta = None
                self.user.perfil.is_banned = False
                self.user.perfil.save(update_fields=[
                    'intentos_fallidos',
                    'ultimo_intento_fallido',
                    'bloqueado_hasta',
                    'is_banned',
                    'fecha_actualizacion',
                ])
        else:
            Usuario.objects.filter(username__iexact=self.username).update(activo=True)

class Usuario(models.Model):
    id = models.AutoField(primary_key=True)
    rol = models.ForeignKey(
        Rol,
        on_delete=models.PROTECT,
        db_column='rol_id',
        related_name='usuarios',
        verbose_name='Rol de Usuario'
    )
    username = models.CharField(max_length=150, unique=True, verbose_name='Nombre de Usuario')
    email = models.EmailField(max_length=150, unique=True, verbose_name='Correo Electrónico')
    password_hash = models.CharField(max_length=255, verbose_name='Contraseña (Hash)')
    nombres = models.CharField(
        max_length=100,
        validators=[validador_nombre_espanol],
        verbose_name='Nombres'
    )
    apellidos = models.CharField(
        max_length=100,
        validators=[validador_nombre_espanol],
        verbose_name='Apellidos'
    )
    telefono = models.CharField(
        max_length=20,
        blank=True,
        null=True,
        validators=[validador_telefono],
        verbose_name='Teléfono'
    )
    activo = models.BooleanField(default=True, verbose_name='¿Usuario Activo?')
    fecha_registro = models.DateTimeField(auto_now_add=True, verbose_name='Fecha de Registro')

    class Meta:
        db_table = 'usuarios'
        verbose_name = 'Usuario Operativo'
        verbose_name_plural = 'Usuarios Operativos'
        ordering = ['-fecha_registro', 'username']

    @staticmethod
    def _es_hash_django_valido(valor):
        if not valor or not isinstance(valor, str):
            return False
        try:
            hasher = identify_hasher(valor)
            hasher.decode(valor)
            return True
        except (ValueError, TypeError, AssertionError, KeyError):
            return False

    def save(self, *args, **kwargs):
        if self.telefono:
            self.telefono = normalizar_telefono_chileno(self.telefono)
        if self.password_hash and not self._es_hash_django_valido(self.password_hash):
            self.password_hash = make_password(self.password_hash)
        super().save(*args, **kwargs)
        if self.rol_id:
            sincronizar_rol_con_grupo(self.rol.nombre)
            user_django = User.objects.filter(username__iexact=self.username).first()
            if user_django is not None:
                sincronizar_usuario_con_grupo(user_django, self.rol.nombre)

    def set_password(self, raw_password):
        self.password_hash = make_password(raw_password)

    def verificar_password(self, raw_password):
        if not raw_password or not self._es_hash_django_valido(self.password_hash):
            return False
        return check_password(raw_password, self.password_hash)

    def __str__(self):
        return f'{self.username} ({self.rol.nombre})'

class Ubicacion(models.Model):
    id = models.AutoField(db_column='id', primary_key=True)
    region = models.CharField(
        db_column='region',
        max_length=100,
        verbose_name='Región'
    )
    comuna = models.CharField(
        db_column='comuna',
        max_length=100,
        verbose_name='Comuna'
    )

    class Meta:
        managed = True
        db_table = 'ubicaciones'
        verbose_name = 'Ubicación Territorial'
        verbose_name_plural = 'Ubicaciones Territoriales'
        ordering = ['region', 'comuna']
        permissions = [
            ('ver_ubicacion', 'Puede consultar y ver ubicaciones y centros de acopio'),
        ]

    def __str__(self):
        return f'{self.comuna}, {self.region}'

class CentroAcopio(models.Model):
    ESTADO_CHOICES = [
        ('OPERATIVO', 'Operativo - Recibiendo Ayuda'),
        ('CAPACIDAD_COMPLETA', 'Capacidad Completa'),
        ('CERRADO', 'Temporalmente Cerrado'),
    ]

    id = models.AutoField(primary_key=True)
    ubicacion = models.ForeignKey(
        Ubicacion,
        on_delete=models.PROTECT,
        db_column='ubicacion_id',
        related_name='centros_acopio',
        verbose_name='Ubicación (Comuna / Región)'
    )
    coordinador = models.ForeignKey(
        Usuario,
        on_delete=models.PROTECT,
        db_column='coordinador_id',
        related_name='centros_acopio',
        limit_choices_to={'rol__nombre': 'COORDINADOR'},
        verbose_name='Coordinador Responsable'
    )
    nombre = models.CharField(max_length=150, verbose_name='Nombre del Centro de Acopio')
    direccion = models.CharField(max_length=255, verbose_name='Dirección Exacta')
    capacidad_maxima_m3 = models.DecimalField(
        max_digits=8,
        decimal_places=2,
        null=True,
        blank=True,
        validators=[MinValueValidator(Decimal('1.00')), MaxValueValidator(Decimal('50000.00'))],
        verbose_name='Capacidad Máxima (m³)'
    )
    estado = models.CharField(
        max_length=30,
        choices=ESTADO_CHOICES,
        default='OPERATIVO',
        verbose_name='Estado Operativo'
    )

    class Meta:
        managed = True
        db_table = 'centros_acopio'
        verbose_name = 'Centro de Acopio'
        verbose_name_plural = 'Centros de Acopio'
        ordering = ['ubicacion__region', 'nombre']

    def __str__(self):
        return f'{self.nombre} ({self.ubicacion.comuna})'

class Catastrofe(models.Model):
    TIPO_CHOICES = [
        ('TERREMOTO', 'Terremoto'),
        ('TSUNAMI', 'Tsunami'),
        ('INCENDIO', 'Incendio Forestal'),
        ('INUNDACION', 'Inundación'),
    ]

    titulo = models.CharField(max_length=150, verbose_name='Título del Incidente')
    tipo = models.CharField(
        max_length=20,
        choices=TIPO_CHOICES,
        verbose_name='Tipo de Catástrofe'
    )
    ubicacion = models.CharField(max_length=100, verbose_name='Región o Comuna')
    ubicacion_territorial = models.ForeignKey(
        Ubicacion,
        on_delete=models.PROTECT,
        null=True,
        blank=True,
        related_name='catastrofes',
        verbose_name='Ubicación Territorial Asociada'
    )
    descripcion = models.TextField(verbose_name='Detalle de la Emergencia')
    imagen_url = models.URLField(
        default='https://images.unsplash.com/photo-1544620347-c4fd4a3d5957?auto=format&fit=crop&w=800&q=80',
        verbose_name='URL de Imagen de Portada',
        help_text='Enlace directo a una fotografía representativa de la zona o del evento'
    )
    activa = models.BooleanField(default=True, verbose_name='¿Alerta Activa?')
    fecha_ocurrencia = models.DateField(verbose_name='Fecha del Evento')

    class Meta:
        verbose_name = 'Catástrofe'
        verbose_name_plural = 'Catástrofes y Alertas'
        ordering = ['-fecha_ocurrencia', '-id']

    def __str__(self):
        return f'{self.titulo} ({self.ubicacion})'

class Donacion(models.Model):
    TIPO_DONACION = [
        ('DINERO', 'Aporte Económico'),
        ('COMIDA', 'Alimentos y Víveres'),
        ('ROPA', 'Ropa y Abrigo'),
    ]
    ESTADO_DONACION = [
        ('REGISTRADA', 'Registrada'),
        ('VERIFICADA', 'Verificada en Centro'),
        ('EN_TRANSITO', 'En Ruta de Despacho'),
        ('ENTREGADA', 'Entregada a Damnificados'),
    ]

    catastrofe = models.ForeignKey(
        Catastrofe,
        on_delete=models.PROTECT,
        related_name='donaciones',
        verbose_name='Catástrofe Destino'
    )
    usuario_donante = models.ForeignKey(
        User,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='donaciones_realizadas',
        verbose_name='Usuario Registrado'
    )
    nombre_donante = models.CharField(max_length=100, verbose_name='Nombre Donante')
    correo_donante = models.EmailField(verbose_name='Correo de Contacto')
    tipo = models.CharField(
        max_length=10,
        choices=TIPO_DONACION,
        verbose_name='Categoría de Ayuda'
    )
    monto_estimado = models.DecimalField(
        max_digits=12,
        decimal_places=2,
        default=Decimal('0.00'),
        validators=[MinValueValidator(Decimal('0.00'))],
        verbose_name='Monto o Valor Estimado (CLP)'
    )
    detalle_o_monto = models.CharField(max_length=200, verbose_name='Detalle del Aporte')
    estado = models.CharField(
        max_length=20,
        choices=ESTADO_DONACION,
        default='REGISTRADA',
        verbose_name='Estado de Trazabilidad'
    )
    fecha_registro = models.DateTimeField(auto_now_add=True, verbose_name='Fecha de Registro')

    class Meta:
        verbose_name = 'Donación'
        verbose_name_plural = 'Historial de Donaciones'
        ordering = ['-fecha_registro']

    def __str__(self):
        return f'{self.nombre_donante} - {self.detalle_o_monto} ({self.get_tipo_display()})'
