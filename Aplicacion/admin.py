# Register your models here.

from django.contrib import admin, messages
from django.contrib.auth.admin import UserAdmin as BaseUserAdmin
from django.contrib.auth.models import User
from django.db.models import Q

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
from .views import _invalidar_sesiones_usuario

def _aplicar_cierre_sesion_si_corresponde(user_obj):
    if not user_obj:
        return
    perfil = Perfil.objects.filter(user=user_obj).first()
    esta_baneado = bool(perfil and perfil.is_banned)
    if esta_baneado and user_obj.is_active:
        user_obj.is_active = False
        user_obj.save(update_fields=['is_active'])
    if not user_obj.is_active or esta_baneado:
        Usuario.objects.filter(username__iexact=user_obj.username).update(activo=False)
        _invalidar_sesiones_usuario(user_obj)

def _restablecer_usuario(user_obj):
    if not user_obj:
        return
    if not user_obj.is_active:
        user_obj.is_active = True
        user_obj.save(update_fields=['is_active'])
    if hasattr(user_obj, 'perfil') and user_obj.perfil:
        user_obj.perfil.intentos_fallidos = 0
        user_obj.perfil.ultimo_intento_fallido = None
        user_obj.perfil.bloqueado_hasta = None
        user_obj.perfil.is_banned = False
        user_obj.perfil.save()
    audit = LoginSecurityAudit.objects.filter(
        Q(user=user_obj) | Q(username__iexact=user_obj.username)
    ).first()
    if audit:
        audit.restablecer()
    Usuario.objects.filter(username__iexact=user_obj.username).update(activo=True)

admin.site.site_header = 'HandRed · Administración Humanitaria y Seguridad (ODS 11 y 13)'
admin.site.site_title = 'Panel Admin HandRed'
admin.site.index_title = 'Gestión Operativa de Emergencias, Centros de Acopio, Usuarios y Desbloqueo de Seguridad'

class PerfilInline(admin.StackedInline):
    model = Perfil
    can_delete = False
    verbose_name_plural = 'Perfil Operativo, Rol HandRed y Estado de Seguridad (1 a 1)'
    fk_name = 'user'

admin.site.unregister(User)

@admin.register(User)
class CustomUserAdmin(BaseUserAdmin):
    inlines = (PerfilInline,)
    list_display = (
        'username',
        'email',
        'first_name',
        'last_name',
        'obtener_rol',
        'obtener_fallos',
        'obtener_estado_seguridad',
        'is_staff',
        'is_active',
    )
    list_filter = ('is_staff', 'is_superuser', 'is_active', 'groups', 'perfil__rol', 'perfil__is_banned')
    search_fields = ('username', 'first_name', 'last_name', 'email', 'perfil__rut')
    ordering = ('username',)
    list_per_page = 25
    actions = ['desbloquear_restablecer_usuarios', 'desactivar_banear_usuarios']

    def save_model(self, request, obj, form, change):
        super().save_model(request, obj, form, change)
        if 'password' in form.changed_data:
            Usuario.objects.filter(username__iexact=obj.username).update(password_hash=obj.password)
        _aplicar_cierre_sesion_si_corresponde(obj)

    def save_related(self, request, form, formsets, change):
        super().save_related(request, form, formsets, change)
        _aplicar_cierre_sesion_si_corresponde(form.instance)

    @admin.action(description='Desactivar / Banear Usuario(s) seleccionado(s)')
    def desactivar_banear_usuarios(self, request, queryset):
        if not (request.user.is_superuser or (hasattr(request.user, 'perfil') and request.user.perfil.rol == 'ADMINISTRADOR')):
            self.message_user(
                request,
                'Permiso denegado: solo el Superadmin/Administrador puede desactivar usuarios.',
                messages.ERROR
            )
            return

        total = 0
        for u in queryset:
            u.is_active = False
            u.save(update_fields=['is_active'])
            if hasattr(u, 'perfil') and u.perfil:
                u.perfil.is_banned = True
                u.perfil.save(update_fields=['is_banned', 'fecha_actualizacion'])
            _aplicar_cierre_sesion_si_corresponde(u)
            total += 1

        self.message_user(
            request,
            f'Se desactivaron {total} cuenta(s) y se invalidaron sus sesiones activas.',
            messages.WARNING
        )

    @admin.display(description='Rol HandRed')
    def obtener_rol(self, obj):
        if hasattr(obj, 'perfil') and obj.perfil:
            return obj.perfil.get_rol_display()
        return 'Administrador / Superadmin' if obj.is_superuser else 'Donante / Sin perfil'

    @admin.display(description='N° Fallos Login')
    def obtener_fallos(self, obj):
        if hasattr(obj, 'login_audit') and obj.login_audit:
            return obj.login_audit.intentos_fallidos
        if hasattr(obj, 'perfil') and obj.perfil:
            return obj.perfil.intentos_fallidos
        return 0

    @admin.display(description='Estado de Seguridad')
    def obtener_estado_seguridad(self, obj):
        if hasattr(obj, 'login_audit') and obj.login_audit:
            return obj.login_audit.estado_actual_detallado()
        if hasattr(obj, 'perfil') and obj.perfil:
            return obj.perfil.obtener_estado_seguridad()
        return 'Activo' if obj.is_active else 'Inactivo / Bloqueado'

    @admin.action(description='Desbloquear / Restablecer Usuario(s) seleccionado(s)')
    def desbloquear_restablecer_usuarios(self, request, queryset):
        if not (request.user.is_superuser or (hasattr(request.user, 'perfil') and request.user.perfil.rol == 'ADMINISTRADOR')):
            self.message_user(
                request,
                'Permiso denegado: solo el Superadmin/Administrador puede desbloquear usuarios.',
                messages.ERROR
            )
            return

        total = 0
        for u in queryset:
            _restablecer_usuario(u)
            total += 1

        self.message_user(
            request,
            f'Se desbloquearon y restablecieron {total} cuenta(s) exitosamente (fallos = 0, is_active = True).',
            messages.SUCCESS
        )

@admin.register(Perfil)
class PerfilAdmin(admin.ModelAdmin):
    list_display = (
        'user',
        'rol',
        'rut',
        'telefono',
        'organizacion',
        'intentos_fallidos',
        'is_banned',
        'estado_seguridad_col',
    )
    list_filter = ('rol', 'is_banned', 'preferencia_notificaciones')
    search_fields = ('user__username', 'user__email', 'rut', 'organizacion', 'telefono')
    ordering = ('user__username',)
    readonly_fields = ('fecha_actualizacion',)
    fieldsets = (
        ('Cuenta y rol', {
            'fields': ('user', 'rol', 'rut', 'organizacion', 'telefono', 'preferencia_notificaciones'),
        }),
        ('Seguridad y bloqueos', {
            'fields': ('intentos_fallidos', 'ultimo_intento_fallido', 'bloqueado_hasta', 'is_banned', 'ip_ultimo_intento'),
        }),
        ('Auditoría', {
            'fields': ('fecha_actualizacion',),
        }),
    )
    list_per_page = 25
    actions = ['desbloquear_perfiles', 'banear_perfiles']

    def save_model(self, request, obj, form, change):
        super().save_model(request, obj, form, change)
        _aplicar_cierre_sesion_si_corresponde(obj.user)

    @admin.action(description='Banear / Desactivar Usuario(s) seleccionado(s)')
    def banear_perfiles(self, request, queryset):
        total = 0
        for perfil in queryset.select_related('user'):
            perfil.is_banned = True
            perfil.save(update_fields=['is_banned', 'fecha_actualizacion'])
            _aplicar_cierre_sesion_si_corresponde(perfil.user)
            total += 1
        self.message_user(
            request,
            f'{total} perfil(es) baneado(s) e invalidación de sesiones ejecutada.',
            messages.WARNING
        )

    @admin.display(description='Estado Actual')
    def estado_seguridad_col(self, obj):
        return obj.obtener_estado_seguridad()

    @admin.action(description='Desbloquear / Restablecer Usuario (reiniciar fallos y activar cuenta)')
    def desbloquear_perfiles(self, request, queryset):
        total = 0
        for perfil in queryset.select_related('user'):
            _restablecer_usuario(perfil.user)
            total += 1
        self.message_user(
            request,
            f'{total} perfil(es) de usuario desbloqueado(s) y restablecido(s) correctamente.',
            messages.SUCCESS
        )

@admin.register(LoginSecurityAudit)
class LoginSecurityAuditAdmin(admin.ModelAdmin):
    list_display = (
        'username',
        'obtener_correo',
        'obtener_rol',
        'intentos_fallidos',
        'ultimo_fallo',
        'obtener_estado_actual',
        'ip_address',
        'is_banned',
    )
    list_filter = ('estado_bloqueo', 'is_banned', 'ultimo_fallo')
    search_fields = ('username', 'user__email', 'ip_address')
    ordering = ('-ultimo_fallo', '-intentos_fallidos')
    readonly_fields = ('ultimo_fallo',)
    fieldsets = (
        ('Usuario e IP', {
            'fields': ('user', 'username', 'ip_address'),
        }),
        ('Estado de bloqueo', {
            'fields': ('intentos_fallidos', 'estado_bloqueo', 'bloqueado_hasta', 'is_banned', 'ultimo_fallo'),
        }),
    )
    list_per_page = 25
    actions = ['accion_desbloquear_restablecer_usuario']

    def _es_superadmin(self, request):
        if not request.user.is_authenticated:
            return False
        if request.user.is_superuser:
            return True
        return hasattr(request.user, 'perfil') and request.user.perfil.rol == 'ADMINISTRADOR'

    def has_module_permission(self, request):
        return self._es_superadmin(request)

    def has_view_permission(self, request, obj=None):
        return self._es_superadmin(request)

    def has_change_permission(self, request, obj=None):
        return self._es_superadmin(request)

    def has_delete_permission(self, request, obj=None):
        return self._es_superadmin(request)

    def save_model(self, request, obj, form, change):
        super().save_model(request, obj, form, change)
        if obj.is_banned or obj.estado_bloqueo == 'PERMANENTE':
            obj.sincronizar_con_perfil_y_usuario()
            _aplicar_cierre_sesion_si_corresponde(obj.user)

    @admin.display(description='Correo Electrónico')
    def obtener_correo(self, obj):
        return obj.user.email if obj.user and obj.user.email else '—'

    @admin.display(description='Rol')
    def obtener_rol(self, obj):
        if obj.user and hasattr(obj.user, 'perfil') and obj.user.perfil:
            return obj.user.perfil.get_rol_display()
        if obj.user and obj.user.is_superuser:
            return 'Administrador / Superadmin'
        return 'Donante / Voluntario'

    @admin.display(description='Estado Actual')
    def obtener_estado_actual(self, obj):
        return obj.estado_actual_detallado()

    @admin.action(description='Desbloquear / Restablecer Usuario')
    def accion_desbloquear_restablecer_usuario(self, request, queryset):
        if not self._es_superadmin(request):
            self.message_user(
                request,
                'Acceso denegado: solo el Superadmin puede desbloquear usuarios.',
                messages.ERROR
            )
            return

        total = 0
        for audit in queryset.select_related('user'):
            audit.restablecer()
            total += 1

        self.message_user(
            request,
            f'Se desbloquearon y restablecieron {total} usuario(s) exitosamente '
            f'(contador reiniciado a 0, penalización temporal limpia y cuenta reactivada).',
            messages.SUCCESS
        )

@admin.register(Catastrofe)
class CatastrofeAdmin(admin.ModelAdmin):
    list_display = ('id', 'titulo', 'tipo', 'ubicacion', 'ubicacion_territorial', 'activa', 'fecha_ocurrencia')
    list_filter = ('activa', 'tipo', 'fecha_ocurrencia')
    search_fields = ('titulo', 'ubicacion', 'descripcion', 'ubicacion_territorial__comuna')
    ordering = ('-fecha_ocurrencia', '-id')
    fieldsets = (
        ('Información general', {
            'fields': ('titulo', 'tipo', 'descripcion', 'imagen_url'),
        }),
        ('Ubicación territorial', {
            'fields': ('ubicacion', 'ubicacion_territorial'),
        }),
        ('Estado operativo', {
            'fields': ('activa', 'fecha_ocurrencia'),
        }),
    )
    list_per_page = 25
    actions = ['activar_catastrofes', 'finalizar_catastrofes']

    @admin.action(description='Activar emergencias seleccionadas')
    def activar_catastrofes(self, request, queryset):
        actualizadas = queryset.update(activa=True)
        self.message_user(request, f'{actualizadas} emergencia(s) marcada(s) como activa(s).')

    @admin.action(description='Finalizar/desactivar emergencias seleccionadas')
    def finalizar_catastrofes(self, request, queryset):
        actualizadas = queryset.update(activa=False)
        self.message_user(request, f'{actualizadas} emergencia(s) finalizada(s) o desactivada(s).')

@admin.register(Donacion)
class DonacionAdmin(admin.ModelAdmin):
    list_display = ('id', 'nombre_donante', 'correo_donante', 'tipo', 'monto_estimado', 'estado', 'catastrofe', 'fecha_registro')
    list_filter = ('tipo', 'estado', 'fecha_registro')
    search_fields = ('nombre_donante', 'correo_donante', 'detalle_o_monto', 'catastrofe__titulo')
    ordering = ('-fecha_registro',)
    readonly_fields = ('fecha_registro',)
    fieldsets = (
        ('Donante y destino', {
            'fields': ('catastrofe', 'usuario_donante', 'nombre_donante', 'correo_donante'),
        }),
        ('Detalle del aporte', {
            'fields': ('tipo', 'monto_estimado', 'detalle_o_monto'),
        }),
        ('Estado y seguimiento', {
            'fields': ('estado', 'fecha_registro'),
        }),
    )
    list_per_page = 25
    actions = ['marcar_verificadas', 'marcar_en_transito', 'marcar_entregadas']

    @admin.action(description='Marcar donaciones seleccionadas como Verificadas')
    def marcar_verificadas(self, request, queryset):
        actualizadas = queryset.update(estado='VERIFICADA')
        self.message_user(request, f'{actualizadas} donación(es) actualizada(s) a Verificada.')

    @admin.action(description='Marcar donaciones seleccionadas como En Tránsito')
    def marcar_en_transito(self, request, queryset):
        actualizadas = queryset.update(estado='EN_TRANSITO')
        self.message_user(request, f'{actualizadas} donación(es) actualizada(s) a En Tránsito.')

    @admin.action(description='Marcar donaciones seleccionadas como Entregadas')
    def marcar_entregadas(self, request, queryset):
        actualizadas = queryset.update(estado='ENTREGADA')
        self.message_user(request, f'{actualizadas} donación(es) actualizada(s) a Entregada.')

@admin.register(Ubicacion)
class UbicacionAdmin(admin.ModelAdmin):
    list_display = ('id', 'comuna', 'region')
    list_filter = ('region',)
    search_fields = ('comuna', 'region')
    ordering = ('region', 'comuna')
    fieldsets = (
        ('División territorial', {
            'fields': ('region', 'comuna'),
        }),
    )
    list_per_page = 25
    actions = ['habilitar_puntos_ubicacion', 'deshabilitar_puntos_ubicacion']

    @admin.action(description='Habilitar puntos de acopio en ubicaciones seleccionadas')
    def habilitar_puntos_ubicacion(self, request, queryset):
        # Ubicacion no tiene estado propio; se habilitan sus centros de acopio asociados
        actualizados = CentroAcopio.objects.filter(ubicacion__in=queryset).update(estado='OPERATIVO')
        self.message_user(
            request,
            f'{actualizados} centro(s) de acopio habilitado(s) como Operativo en las ubicaciones seleccionadas.',
        )

    @admin.action(description='Deshabilitar puntos de acopio en ubicaciones seleccionadas')
    def deshabilitar_puntos_ubicacion(self, request, queryset):
        # Ubicacion no tiene estado propio; se cierran sus centros de acopio asociados
        actualizados = CentroAcopio.objects.filter(ubicacion__in=queryset).update(estado='CERRADO')
        self.message_user(
            request,
            f'{actualizados} centro(s) de acopio deshabilitado(s) como Cerrado en las ubicaciones seleccionadas.',
        )

@admin.register(CentroAcopio)
class CentroAcopioAdmin(admin.ModelAdmin):
    list_display = ('id', 'nombre', 'ubicacion', 'direccion', 'capacidad_maxima_m3', 'estado', 'coordinador')
    list_filter = ('estado', 'ubicacion__region')
    search_fields = ('nombre', 'direccion', 'ubicacion__comuna', 'ubicacion__region', 'coordinador__username', 'coordinador__nombres', 'coordinador__apellidos')
    ordering = ('ubicacion__region', 'nombre')
    fieldsets = (
        ('Identificación del centro', {
            'fields': ('nombre', 'ubicacion', 'direccion'),
        }),
        ('Operación y capacidad', {
            'fields': ('coordinador', 'capacidad_maxima_m3', 'estado'),
        }),
    )
    list_per_page = 25
    actions = ['marcar_centros_operativos', 'marcar_centros_cerrados']

    @admin.action(description='Habilitar centros seleccionados (Operativo)')
    def marcar_centros_operativos(self, request, queryset):
        actualizados = queryset.update(estado='OPERATIVO')
        self.message_user(request, f'{actualizados} centro(s) de acopio marcado(s) como Operativo.')

    @admin.action(description='Deshabilitar centros seleccionados (Cerrado)')
    def marcar_centros_cerrados(self, request, queryset):
        actualizados = queryset.update(estado='CERRADO')
        self.message_user(request, f'{actualizados} centro(s) de acopio marcado(s) como Cerrado.')

@admin.register(Usuario)
class UsuarioAdmin(admin.ModelAdmin):
    list_display = ('id', 'username', 'email', 'nombres', 'apellidos', 'rol', 'telefono', 'activo', 'fecha_registro')
    list_filter = ('rol', 'activo', 'fecha_registro')
    search_fields = ('username', 'email', 'nombres', 'apellidos', 'telefono')
    ordering = ('-fecha_registro', 'username')
    readonly_fields = ('fecha_registro', 'resumen_hash_seguro')
    fieldsets = (
        ('Credenciales y rol', {
            'fields': ('rol', 'username', 'email', 'resumen_hash_seguro'),
        }),
        ('Datos personales', {
            'fields': ('nombres', 'apellidos', 'telefono'),
        }),
        ('Estado y registro', {
            'fields': ('activo', 'fecha_registro'),
        }),
    )
    list_per_page = 25

    @admin.display(description='Estado de Hash Criptográfico')
    def resumen_hash_seguro(self, obj):
        if not obj or not obj.password_hash:
            return 'Sin contraseña configurada'
        algoritmo = obj.password_hash.split('$', 1)[0] if '$' in obj.password_hash else 'hash'
        return f'Protegido ({algoritmo}$••••••••)'

    def save_model(self, request, obj, form, change):
        super().save_model(request, obj, form, change)
        if not obj.activo:
            user_django = User.objects.filter(username__iexact=obj.username).first()
            if user_django and user_django.is_active:
                user_django.is_active = False
                user_django.save(update_fields=['is_active'])
            _aplicar_cierre_sesion_si_corresponde(user_django)

@admin.register(Rol)
class RolAdmin(admin.ModelAdmin):
    list_display = ('id', 'nombre', 'descripcion')
    list_filter = ('nombre',)
    search_fields = ('nombre', 'descripcion')
    ordering = ('id',)
    fieldsets = (
        ('Definición del rol', {
            'fields': ('nombre', 'descripcion'),
        }),
    )
    list_per_page = 25
