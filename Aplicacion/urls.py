from django.urls import path

from . import views

urlpatterns = [
    path('', views.home_catastrofes, name='home'),
    path('healthz/', views.healthcheck_view, name='healthcheck'),
    path('dashboard/', views.dashboard, name='dashboard'),
    path('login/', views.login_view, name='login'),
    path('registro/', views.registro_view, name='registro'),
    path('logout/', views.logout_view, name='logout'),
    path('cookies/', views.configurar_cookies_perfil, name='configurar_cookies_perfil'),
    path('estado-sesion-cookies/', views.estado_sesion_cookies, name='estado_sesion_cookies'),

    path('gestion/usuarios/', views.gestionar_usuarios_roles, name='gestionar_usuarios_roles'),
    path('gestion/usuarios/<int:user_id>/rol/', views.cambiar_rol_usuario, name='cambiar_rol_usuario'),
    path('panel-desbloqueo/', views.panel_desbloqueo_view, name='panel_desbloqueo'),
    path('panel-desbloqueo/desbloquear/<int:user_id>/', views.desbloquear_usuario_view, name='desbloquear_usuario'),
    path('panel-desbloqueo/auditoria/<int:audit_id>/desbloquear/', views.desbloquear_auditoria_view, name='desbloquear_auditoria'),

    path('logistica/', views.panel_logistica, name='panel_logistica'),
    path('logistica/donacion/<int:donacion_id>/estado/', views.actualizar_estado_donacion, name='actualizar_estado_donacion'),

    path('operaciones/emergencias/', views.gestionar_emergencias, name='gestionar_emergencias'),
    path('operaciones/emergencias/crear/', views.crear_emergencia, name='crear_emergencia'),
    path('operaciones/emergencias/<int:emergencia_id>/editar/', views.editar_emergencia, name='editar_emergencia'),
    path('operaciones/emergencias/<int:emergencia_id>/eliminar/', views.eliminar_emergencia, name='eliminar_emergencia'),
    path('catastrofe/<int:catastrofe_id>/donar/', views.detalle_y_donar, name='detalle_y_donar'),
    path('mis-donaciones/', views.mis_donaciones, name='mis_donaciones'),
    path('donaciones/<int:pk>/editar/', views.editar_donacion, name='editar_donacion'),
    path('donaciones/<int:pk>/eliminar/', views.eliminar_donacion, name='eliminar_donacion'),
    path('catastrofes/crear/', views.crear_catastrofe, name='crear_catastrofe'),
    path('catastrofes/editar/<int:id>/', views.editar_catastrofe, name='editar_catastrofe'),
    path('catastrofes/eliminar/<int:id>/', views.eliminar_catastrofe, name='eliminar_catastrofe'),

    path('ubicaciones/', views.listar_ubicaciones, name='listar_ubicaciones'),
    path('ubicaciones/<int:id>/', views.detalle_ubicacion, name='detalle_ubicacion'),
    path('ubicaciones/crear/', views.crear_ubicacion, name='crear_ubicacion'),
    path('ubicaciones/editar/<int:id>/', views.editar_ubicacion, name='editar_ubicacion'),
    path('ubicaciones/eliminar/<int:id>/', views.eliminar_ubicacion, name='eliminar_ubicacion'),
]
