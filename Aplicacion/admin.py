"""
Configuración avanzada de Django Admin para la plataforma HandRed
(Criterios 4, 5 y 6 de la Rúbrica de Evaluación).
Incluye personalización de list_display, list_filter, search_fields,
ordering, list_per_page = 15, date_hierarchy, readonly_fields, inlines,
acciones por lote (batch actions) e integración con User y Group de Django Auth.
"""

from django.contrib import admin, messages
from django.contrib.auth.admin import UserAdmin as BaseUserAdmin
from django.contrib.auth.models import User
from django.db.models import Q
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

# Personalización institucional del encabezado del Panel Administrativo
admin.site.site_header = "HandRed · Administración Humanitaria y Seguridad (ODS 11 y 13)"
admin.site.site_title = "Panel Admin HandRed"
admin.site.index_title = "Gestión Operativa de Emergencias, Centros de Acopio, Usuarios y Desbloqueo de Seguridad"


# ==============================================================================
# INTEGRACIÓN CON USUARIOS, PERFILES Y AUDITORÍA ANTIFUERZA BRUTA
# ==============================================================================

class PerfilInline(admin.StackedInline):
    """Permite gestionar el Perfil y Rol directamente dentro del formulario User de Django."""
    model = Perfil
    can_delete = False
    verbose_name_plural = "Perfil Operativo, Rol HandRed y Estado de Seguridad (1 a 1)"
    fk_name = 'user'


admin.site.unregister(User)


@admin.register(User)
class CustomUserAdmin(BaseUserAdmin):
    """Extiende el UserAdmin nativo mostrando el rol de Perfil, estado de bloqueo y acción de desbloqueo."""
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
    list_per_page = 15
    actions = ['desbloquear_restablecer_usuarios']

    @admin.display(description="Rol HandRed")
    def obtener_rol(self, obj):
        if hasattr(obj, 'perfil') and obj.perfil:
            return obj.perfil.get_rol_display()
        return "Administrador / Superadmin" if obj.is_superuser else "Donante / Sin perfil"

    @admin.display(description="N° Fallos Login")
    def obtener_fallos(self, obj):
        if hasattr(obj, 'login_audit') and obj.login_audit:
            return obj.login_audit.intentos_fallidos
        if hasattr(obj, 'perfil') and obj.perfil:
            return obj.perfil.intentos_fallidos
        return 0

    @admin.display(description="Estado de Seguridad")
    def obtener_estado_seguridad(self, obj):
        if hasattr(obj, 'login_audit') and obj.login_audit:
            return obj.login_audit.estado_actual_detallado()
        if hasattr(obj, 'perfil') and obj.perfil:
            return obj.perfil.obtener_estado_seguridad()
        return "Activo" if obj.is_active else "Inactivo / Bloqueado"

    @admin.action(description="Desbloquear / Restablecer Usuario(s) seleccionado(s)")
    def desbloquear_restablecer_usuarios(self, request, queryset):
        if not (request.user.is_superuser or (hasattr(request.user, 'perfil') and request.user.perfil.rol == 'ADMINISTRADOR')):
            self.message_user(
                request,
                "Permiso denegado: solo el Superadmin/Administrador puede desbloquear usuarios.",
                messages.ERROR
            )
            return

        total = 0
        for u in queryset:
            u.is_active = True
            u.save(update_fields=['is_active'])
            if hasattr(u, 'perfil') and u.perfil:
                u.perfil.intentos_fallidos = 0
                u.perfil.ultimo_intento_fallido = None
                u.perfil.bloqueado_hasta = None
                u.perfil.is_banned = False
                u.perfil.save()
            audit = LoginSecurityAudit.objects.filter(Q(user=u) | Q(username__iexact=u.username)).first()
            if audit:
                audit.restablecer()
            Usuario.objects.filter(username__iexact=u.username).update(activo=True)
            total += 1

        self.message_user(
            request,
            f"Se desbloquearon y restablecieron {total} cuenta(s) exitosamente (fallos = 0, is_active = True).",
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
        'ultimo_intento_fallido',
        'is_banned',
        'estado_seguridad_col',
        'fecha_actualizacion',
    )
    list_filter = ('rol', 'is_banned', 'preferencia_notificaciones', 'fecha_actualizacion')
    search_fields = ('user__username', 'user__email', 'rut', 'organizacion', 'telefono')
    ordering = ('user__username',)
    readonly_fields = ('fecha_actualizacion',)
    list_per_page = 15
    actions = ['desbloquear_perfiles']

    @admin.display(description="Estado Actual")
    def estado_seguridad_col(self, obj):
        return obj.obtener_estado_seguridad()

    @admin.action(description="Desbloquear / Restablecer Usuario (reiniciar fallos y activar cuenta)")
    def desbloquear_perfiles(self, request, queryset):
        total = 0
        for perfil in queryset.select_related('user'):
            perfil.intentos_fallidos = 0
            perfil.ultimo_intento_fallido = None
            perfil.bloqueado_hasta = None
            perfil.is_banned = False
            perfil.save()
            if not perfil.user.is_active:
                perfil.user.is_active = True
                perfil.user.save(update_fields=['is_active'])
            audit = LoginSecurityAudit.objects.filter(
                Q(user=perfil.user) | Q(username__iexact=perfil.user.username)
            ).first()
            if audit:
                audit.restablecer()
            Usuario.objects.filter(username__iexact=perfil.user.username).update(activo=True)
            total += 1
        self.message_user(
            request,
            f"{total} perfil(es) de usuario desbloqueado(s) y restablecido(s) correctamente.",
            messages.SUCCESS
        )


@admin.register(LoginSecurityAudit)
class LoginSecurityAuditAdmin(admin.ModelAdmin):
    """
    Panel de Desbaneo y Auditoría Antifuerza Bruta en Django Admin
    accesible exclusivamente por Superadmin / Administrador.
    """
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
    list_per_page = 15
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

    @admin.display(description="Correo Electrónico")
    def obtener_correo(self, obj):
        return obj.user.email if obj.user and obj.user.email else "—"

    @admin.display(description="Rol")
    def obtener_rol(self, obj):
        if obj.user and hasattr(obj.user, 'perfil') and obj.user.perfil:
            return obj.user.perfil.get_rol_display()
        if obj.user and obj.user.is_superuser:
            return "Administrador / Superadmin"
        return "Donante / Voluntario"

    @admin.display(description="Estado Actual")
    def obtener_estado_actual(self, obj):
        return obj.estado_actual_detallado()

    @admin.action(description="Desbloquear / Restablecer Usuario")
    def accion_desbloquear_restablecer_usuario(self, request, queryset):
        if not self._es_superadmin(request):
            self.message_user(
                request,
                "Acceso denegado: solo el Superadmin puede desbloquear usuarios.",
                messages.ERROR
            )
            return

        total = 0
        for audit in queryset.select_related('user'):
            audit.restablecer()
            total += 1

        self.message_user(
            request,
            f"Se desbloquearon y restablecieron {total} usuario(s) exitosamente "
            f"(contador reiniciado a 0, penalización temporal limpia y cuenta reactivada).",
            messages.SUCCESS
        )


# ==============================================================================
# ADMINISTRACIÓN DE CATÁSTROFES Y DONACIONES
# ==============================================================================

class DonacionInline(admin.TabularInline):
    """Muestra las donaciones recibidas dentro del detalle de una Catástrofe."""
    model = Donacion
    extra = 0
    fields = ('nombre_donante', 'correo_donante', 'tipo', 'monto_estimado', 'detalle_o_monto', 'estado', 'fecha_registro')
    readonly_fields = ('fecha_registro',)


@admin.register(Catastrofe)
class CatastrofeAdmin(admin.ModelAdmin):
    list_display = ('id', 'titulo', 'tipo', 'ubicacion', 'ubicacion_territorial', 'activa', 'fecha_ocurrencia', 'total_donaciones')
    list_display_links = ('id', 'titulo')
    list_filter = ('activa', 'tipo', 'fecha_ocurrencia', 'ubicacion_territorial__region')
    search_fields = ('titulo', 'ubicacion', 'descripcion', 'ubicacion_territorial__comuna')
    ordering = ('-fecha_ocurrencia', '-id')
    date_hierarchy = 'fecha_ocurrencia'
    list_per_page = 15
    inlines = [DonacionInline]
    actions = ['activar_alertas', 'cerrar_alertas']

    @admin.display(description="N° Donaciones")
    def total_donaciones(self, obj):
        return obj.donaciones.count()

    @admin.action(description="Activar alertas de catástrofes seleccionadas")
    def activar_alertas(self, request, queryset):
        actualizadas = queryset.update(activa=True)
        self.message_user(
            request,
            f"Se activaron {actualizadas} alerta(s) de emergencia exitosamente.",
            messages.SUCCESS
        )

    @admin.action(description="Cerrar/Finalizar alertas de catástrofes seleccionadas")
    def cerrar_alertas(self, request, queryset):
        actualizadas = queryset.update(activa=False)
        self.message_user(
            request,
            f"Se cerraron {actualizadas} campaña(s) de emergencia.",
            messages.WARNING
        )


@admin.register(Donacion)
class DonacionAdmin(admin.ModelAdmin):
    list_display = (
        'id',
        'nombre_donante',
        'correo_donante',
        'tipo',
        'detalle_o_monto',
        'monto_estimado',
        'estado',
        'catastrofe',
        'fecha_registro',
    )
    list_display_links = ('id', 'nombre_donante')
    list_filter = ('tipo', 'estado', 'fecha_registro', 'catastrofe')
    search_fields = ('nombre_donante', 'correo_donante', 'detalle_o_monto', 'catastrofe__titulo')
    ordering = ('-fecha_registro',)
    date_hierarchy = 'fecha_registro'
    readonly_fields = ('fecha_registro',)
    list_per_page = 15
    actions = ['marcar_verificadas', 'marcar_en_transito', 'marcar_entregadas']

    @admin.action(description="Marcar donaciones seleccionadas como VERIFICADAS")
    def marcar_verificadas(self, request, queryset):
        total = queryset.update(estado='VERIFICADA')
        self.message_user(request, f"{total} donación(es) marcada(s) como Verificadas.", messages.SUCCESS)

    @admin.action(description="Marcar donaciones seleccionadas EN RUTA DE DESPACHO")
    def marcar_en_transito(self, request, queryset):
        total = queryset.update(estado='EN_TRANSITO')
        self.message_user(request, f"{total} donación(es) actualizada(s) a En Ruta de Despacho.", messages.INFO)

    @admin.action(description="Marcar donaciones seleccionadas como ENTREGADAS")
    def marcar_entregadas(self, request, queryset):
        total = queryset.update(estado='ENTREGADA')
        self.message_user(request, f"{total} donación(es) marcada(s) como Entregadas a damnificados.", messages.SUCCESS)


# ==============================================================================
# ADMINISTRACIÓN DE UBICACIONES Y CENTROS DE ACOPIO
# ==============================================================================

class CentroAcopioInline(admin.TabularInline):
    model = CentroAcopio
    extra = 0
    fields = ('nombre', 'direccion', 'capacidad_maxima_m3', 'estado', 'coordinador')


@admin.register(Ubicacion)
class UbicacionAdmin(admin.ModelAdmin):
    list_display = ('id', 'comuna', 'region', 'cantidad_centros', 'cantidad_emergencias')
    list_display_links = ('id', 'comuna')
    list_filter = ('region',)
    search_fields = ('comuna', 'region', 'id')
    ordering = ('region', 'comuna')
    list_per_page = 15
    inlines = [CentroAcopioInline]

    @admin.display(description="Centros de Acopio")
    def cantidad_centros(self, obj):
        return obj.centros_acopio.count()

    @admin.display(description="Alertas Asociadas")
    def cantidad_emergencias(self, obj):
        return obj.catastrofes.count()


@admin.register(CentroAcopio)
class CentroAcopioAdmin(admin.ModelAdmin):
    list_display = ('id', 'nombre', 'ubicacion', 'direccion', 'capacidad_maxima_m3', 'estado', 'coordinador')
    list_display_links = ('id', 'nombre')
    list_filter = ('estado', 'ubicacion__region')
    search_fields = ('nombre', 'direccion', 'ubicacion__comuna', 'ubicacion__region', 'coordinador__username', 'coordinador__nombres', 'coordinador__apellidos')
    ordering = ('ubicacion__region', 'nombre')
    list_per_page = 15
    actions = ['marcar_operativos', 'marcar_capacidad_completa', 'marcar_cerrados']

    @admin.action(description="Habilitar centros seleccionados como OPERATIVOS")
    def marcar_operativos(self, request, queryset):
        total = queryset.update(estado='OPERATIVO')
        self.message_user(request, f"{total} centro(s) de acopio habilitado(s) como Operativos.", messages.SUCCESS)

    @admin.action(description="Marcar centros seleccionados con CAPACIDAD COMPLETA")
    def marcar_capacidad_completa(self, request, queryset):
        total = queryset.update(estado='CAPACIDAD_COMPLETA')
        self.message_user(request, f"{total} centro(s) actualizado(s) a Capacidad Completa.", messages.WARNING)

    @admin.action(description="Marcar centros seleccionados como CERRADOS")
    def marcar_cerrados(self, request, queryset):
        total = queryset.update(estado='CERRADO')
        self.message_user(request, f"{total} centro(s) marcado(s) como Cerrados.", messages.ERROR)


# ==============================================================================
# ADMINISTRACIÓN DE ROLES Y USUARIOS DE DOMINIO
# ==============================================================================

@admin.register(Rol)
class RolAdmin(admin.ModelAdmin):
    list_display = ('id', 'nombre', 'descripcion', 'total_usuarios')
    list_filter = ('nombre',)
    search_fields = ('nombre', 'descripcion')
    ordering = ('nombre',)
    list_per_page = 15

    @admin.display(description="Usuarios Asignados")
    def total_usuarios(self, obj):
        return obj.usuarios.count()


@admin.register(Usuario)
class UsuarioAdmin(admin.ModelAdmin):
    list_display = ('id', 'username', 'email', 'nombres', 'apellidos', 'rol', 'telefono', 'activo', 'fecha_registro')
    list_display_links = ('id', 'username')
    list_filter = ('rol', 'activo', 'fecha_registro')
    search_fields = ('username', 'email', 'nombres', 'apellidos', 'telefono')
    ordering = ('-fecha_registro', 'username')
    date_hierarchy = 'fecha_registro'
    readonly_fields = ('fecha_registro',)
    list_per_page = 15
