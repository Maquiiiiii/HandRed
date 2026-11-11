"""
Configuración de rutas (URLconf) para ProyectoEvaluacion (HandRed).
"""
from django.contrib import admin
from django.urls import path
from Aplicacion import views

urlpatterns = [
    # Panel Administrativo de Django
    path('admin/', admin.site.urls),

    # Vistas de autenticación, registro público (solo Donantes), sesiones, cookies y dashboard
    path('', views.home_catastrofes, name='home'),
    path('dashboard/', views.dashboard, name='dashboard'),
    path('login/', views.login_view, name='login'),
    path('registro/', views.registro_view, name='registro'),
    path('logout/', views.logout_view, name='logout'),
    path('cookies/', views.configurar_cookies_perfil, name='configurar_cookies_perfil'),
    path('estado-sesion-cookies/', views.estado_sesion_cookies, name='estado_sesion_cookies'),

    # Panel de Gestión de Perfiles Privilegiados y Panel de Desbloqueo Antifuerza Bruta (Exclusivo Superadmin/Administrador)
    path('gestion/usuarios/', views.gestionar_usuarios_roles, name='gestionar_usuarios_roles'),
    path('panel-desbloqueo/', views.panel_desbloqueo_view, name='panel_desbloqueo'),
    path('panel-desbloqueo/desbloquear/<int:user_id>/', views.desbloquear_usuario_view, name='desbloquear_usuario'),
    path('panel-desbloqueo/auditoria/<int:audit_id>/desbloquear/', views.desbloquear_auditoria_view, name='desbloquear_auditoria'),
    path('gestion/desbloqueo/', views.panel_desbloqueo_view, name='gestion_desbloqueo'),

    # Módulo de Logística y Despacho (Rol Transportista, Coordinador y Administrador)
    path('logistica/', views.panel_logistica, name='panel_logistica'),
    path('logistica/donacion/<int:donacion_id>/estado/', views.actualizar_estado_donacion, name='actualizar_estado_donacion'),

    # CRUD de Catástrofes y Registro de Donaciones
    path('catastrofe/<int:catastrofe_id>/donar/', views.detalle_y_donar, name='detalle_y_donar'),
    path('catastrofes/crear/', views.crear_catastrofe, name='crear_catastrofe'),
    path('catastrofes/editar/<int:id>/', views.editar_catastrofe, name='editar_catastrofe'),
    path('catastrofes/eliminar/<int:id>/', views.eliminar_catastrofe, name='eliminar_catastrofe'),

    # CRUD Completo de Ubicaciones / Centros de Acopio (Protegido para usuarios autenticados)
    path('ubicaciones/', views.listar_ubicaciones, name='listar_ubicaciones'),
    path('ubicaciones/<int:id>/', views.detalle_ubicacion, name='detalle_ubicacion'),
    path('ubicaciones/crear/', views.crear_ubicacion, name='crear_ubicacion'),
    path('ubicaciones/editar/<int:id>/', views.editar_ubicacion, name='editar_ubicacion'),
    path('ubicaciones/eliminar/<int:id>/', views.eliminar_ubicacion, name='eliminar_ubicacion'),

    # Rutas alias por compatibilidad
    path('ubicaciones/lista/', views.listar_ubicaciones, name='ubicacion_lista'),
    path('ubicaciones/nuevo/', views.crear_ubicacion, name='ubicacion_crear'),
    path('ubicaciones/editar-item/<int:pk>/', views.editar_ubicacion, name='ubicacion_editar'),
    path('ubicaciones/eliminar-item/<int:pk>/', views.eliminar_ubicacion, name='ubicacion_eliminar'),
]
