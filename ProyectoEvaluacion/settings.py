"""
Django settings for ProyectoEvaluacion project (Plataforma Humanitaria HandRed).
Alineado con ODS 11 (Ciudades y Comunidades Sostenibles) y ODS 13 (Acción por el Clima).
"""

import os
from pathlib import Path

# Ruta base del proyecto
BASE_DIR = Path(__file__).resolve().parent.parent

# Clave secreta de desarrollo (configurable mediante variable de entorno en producción)
SECRET_KEY = os.environ.get(
    'DJANGO_SECRET_KEY',
    'django-insecure-_&h)(b3p0!s@4p34)bcmz#)5i1(3gvjya(cx$@os2y#b(9&02*'
)

# Modo depuración activo para entorno académico local
DEBUG = True

ALLOWED_HOSTS = ['*']


# ==============================================================================
# DEFINICIÓN DE APLICACIONES Y MIDDLEWARES
# ==============================================================================

INSTALLED_APPS = [
    'django.contrib.admin',
    'django.contrib.auth',
    'django.contrib.contenttypes',
    'django.contrib.sessions',
    'django.contrib.messages',
    'django.contrib.staticfiles',
    'Aplicacion',
]

MIDDLEWARE = [
    'django.middleware.security.SecurityMiddleware',
    'django.contrib.sessions.middleware.SessionMiddleware',
    'django.middleware.common.CommonMiddleware',
    'django.middleware.csrf.CsrfViewMiddleware',
    'django.contrib.auth.middleware.AuthenticationMiddleware',
    'django.contrib.messages.middleware.MessageMiddleware',
    'django.middleware.clickjacking.XFrameOptionsMiddleware',
]

ROOT_URLCONF = 'ProyectoEvaluacion.urls'

TEMPLATES = [
    {
        'BACKEND': 'django.template.backends.django.DjangoTemplates',
        'DIRS': [os.path.join(BASE_DIR, 'templates')],
        'APP_DIRS': True,
        'OPTIONS': {
            'context_processors': [
                'django.template.context_processors.request',
                'django.contrib.auth.context_processors.auth',
                'django.contrib.messages.context_processors.messages',
            ],
        },
    },
]

WSGI_APPLICATION = 'ProyectoEvaluacion.wsgi.application'


# ==============================================================================
# CRITERIO 1: CONEXIÓN A BASE DE DATOS RELACIONAL (MySQL / MariaDB)
# ==============================================================================
# Variables explícitas de conexión con soporte para variables de entorno.
# Utiliza el conector oficial `mysqlclient` (MySQLdb) y codificación `utf8mb4`
# para soportar caracteres especiales, tildes y emojis sin pérdida de datos.

DB_NAME = os.environ.get('DB_NAME', 'handred')
DB_USER = os.environ.get('DB_USER', 'root')
DB_PASSWORD = os.environ.get('DB_PASSWORD', '')
DB_HOST = os.environ.get('DB_HOST', 'localhost')
DB_PORT = os.environ.get('DB_PORT', '3306')
DB_CHARSET = 'utf8mb4'

DATABASES = {
    'default': {
        'ENGINE': 'django.db.backends.mysql',
        'NAME': DB_NAME,
        'USER': DB_USER,
        'PASSWORD': DB_PASSWORD,
        'HOST': DB_HOST,
        'PORT': DB_PORT,
        'OPTIONS': {
            'charset': DB_CHARSET,
            'init_command': "SET sql_mode='STRICT_TRANS_TABLES'",
        },
    }
}


# ==============================================================================
# CRITERIOS 7, 8, 9, 10, 11 Y 12: AUTENTICACIÓN, SESIONES Y COOKIES
# ==============================================================================

# Rutas nativas de redirección para @login_required y vistas de autenticación
LOGIN_URL = 'login'
LOGIN_REDIRECT_URL = 'dashboard'
LOGOUT_REDIRECT_URL = 'home'

# Configuración de Sesiones en Servidor (tabla django_session)
SESSION_ENGINE = 'django.contrib.sessions.backends.db'
SESSION_COOKIE_NAME = 'sessionid'
SESSION_COOKIE_AGE = 1209600  # 2 semanas en segundos (1.209.600 s)
SESSION_EXPIRE_AT_BROWSER_CLOSE = False
SESSION_SAVE_EVERY_REQUEST = True
SESSION_COOKIE_HTTPONLY = True  # Protege sessionid frente a accesos maliciosos por XSS
SESSION_COOKIE_SAMESITE = 'Lax'

# Configuración de Cookie de Protección CSRF
CSRF_COOKIE_NAME = 'csrftoken'
CSRF_COOKIE_SAMESITE = 'Lax'


# ==============================================================================
# VALIDACIÓN DE CONTRASEÑAS NATIVA DE DJANGO AUTH
# ==============================================================================

AUTH_PASSWORD_VALIDATORS = [
    {
        'NAME': 'django.contrib.auth.password_validation.UserAttributeSimilarityValidator',
    },
    {
        'NAME': 'django.contrib.auth.password_validation.MinimumLengthValidator',
    },
    {
        'NAME': 'django.contrib.auth.password_validation.CommonPasswordValidator',
    },
    {
        'NAME': 'django.contrib.auth.password_validation.NumericPasswordValidator',
    },
]


# ==============================================================================
# INTERNACIONALIZACIÓN Y ARCHIVOS ESTÁTICOS
# ==============================================================================

LANGUAGE_CODE = 'es-cl'

TIME_ZONE = 'America/Santiago'

USE_I18N = True

USE_TZ = True

STATIC_URL = 'static/'

DEFAULT_AUTO_FIELD = 'django.db.models.BigAutoField'
