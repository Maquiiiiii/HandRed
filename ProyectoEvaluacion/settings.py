"""
Django settings for ProyectoEvaluacion project (HandRed).

Hardened configuration aligned with OWASP Top 10, ISO/IEC 27001/27002,
Ley 21.459 (Chile) and 12-Factor Cloud Computing practices.
"""

import importlib.util
import os
import sys
from pathlib import Path
from urllib.parse import urlparse

from django.core.exceptions import ImproperlyConfigured
from django.core.management.utils import get_random_secret_key

BASE_DIR = Path(__file__).resolve().parent.parent

try:
    from dotenv import load_dotenv

    load_dotenv(BASE_DIR / '.env', override=False)
except ImportError:
    pass


def _env_bool(name: str, default: bool = False) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in ('1', 'true', 'yes', 'on')


def _env_list(name: str, default: str = '') -> list[str]:
    raw = os.environ.get(name, default)
    return [item.strip() for item in raw.split(',') if item.strip()]


IS_TEST_RUN = 'test' in sys.argv
DEBUG = _env_bool('DJANGO_DEBUG', default=False)

_raw_secret_key = os.environ.get('DJANGO_SECRET_KEY', '').strip()
if not _raw_secret_key or _raw_secret_key.startswith('django-insecure-'):
    if not DEBUG and not IS_TEST_RUN:
        raise ImproperlyConfigured(
            'Seguridad crítica: Debe definir una DJANGO_SECRET_KEY robusta (>= 50 caracteres) '
            'en las variables de entorno cuando DJANGO_DEBUG=False.'
        )
    SECRET_KEY = get_random_secret_key()
else:
    SECRET_KEY = _raw_secret_key

_allowed_hosts = _env_list(
    'DJANGO_ALLOWED_HOSTS',
    'localhost,127.0.0.1,[::1],testserver',
)
if not DEBUG:
    _allowed_hosts = [h for h in _allowed_hosts if h != '*']
    if not _allowed_hosts:
        raise ImproperlyConfigured(
            'Seguridad crítica: DJANGO_ALLOWED_HOSTS no puede estar vacío ni usar "*" en producción.'
        )
ALLOWED_HOSTS = _allowed_hosts

CSRF_TRUSTED_ORIGINS = _env_list(
    'DJANGO_CSRF_TRUSTED_ORIGINS',
    'http://localhost:8000,http://127.0.0.1:8000',
)

TRUSTED_PROXY_IPS = set(_env_list('DJANGO_TRUSTED_PROXIES', ''))


# Application definition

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
]

if importlib.util.find_spec('whitenoise') is not None:
    MIDDLEWARE.append('whitenoise.middleware.WhiteNoiseMiddleware')

MIDDLEWARE += [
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


# Database configuration (Cloud-ready: DATABASE_URL, MySQL/MariaDB, PostgreSQL & SQLite test mode)

def _build_database_config() -> dict:
    use_sqlite_tests = _env_bool('USE_SQLITE_FOR_TESTS', default=True)
    force_mysql_tests = _env_bool('FORCE_MYSQL_TESTS', default=False)
    db_engine_env = os.environ.get('DB_ENGINE', 'mysql').strip().lower()

    if (IS_TEST_RUN and use_sqlite_tests and not force_mysql_tests) or db_engine_env in (
        'sqlite',
        'sqlite3',
        'django.db.backends.sqlite3',
    ):
        sqlite_name = os.environ.get('SQLITE_PATH', str(BASE_DIR / 'db.sqlite3'))
        return {
            'ENGINE': 'django.db.backends.sqlite3',
            'NAME': ':memory:' if IS_TEST_RUN else sqlite_name,
        }

    database_url = os.environ.get('DATABASE_URL', '').strip()
    if database_url:
        parsed = urlparse(database_url)
        scheme = parsed.scheme.lower()
        engine_map = {
            'mysql': 'django.db.backends.mysql',
            'mariadb': 'django.db.backends.mysql',
            'postgres': 'django.db.backends.postgresql',
            'postgresql': 'django.db.backends.postgresql',
            'sqlite': 'django.db.backends.sqlite3',
        }
        engine = engine_map.get(scheme, 'django.db.backends.mysql')
        if engine == 'django.db.backends.sqlite3':
            return {
                'ENGINE': engine,
                'NAME': parsed.path.lstrip('/') or str(BASE_DIR / 'db.sqlite3'),
            }
        cfg = {
            'ENGINE': engine,
            'NAME': parsed.path.lstrip('/'),
            'USER': parsed.username or '',
            'PASSWORD': parsed.password or '',
            'HOST': parsed.hostname or 'localhost',
            'PORT': str(parsed.port or (3306 if 'mysql' in engine else 5432)),
            'CONN_MAX_AGE': int(os.environ.get('DB_CONN_MAX_AGE', '60')),
        }
        if 'mysql' in engine:
            cfg['OPTIONS'] = {
                'charset': 'utf8mb4',
                'init_command': "SET sql_mode='STRICT_TRANS_TABLES'",
            }
        return cfg

    mysql_options: dict = {
        'charset': 'utf8mb4',
        'init_command': "SET sql_mode='STRICT_TRANS_TABLES'",
    }
    db_ssl_ca = os.environ.get('DB_SSL_CA', '').strip()
    if db_ssl_ca:
        mysql_options['ssl'] = {'ca': db_ssl_ca}

    return {
        'ENGINE': 'django.db.backends.mysql',
        'NAME': os.environ.get('DB_NAME', 'handred'),
        'USER': os.environ.get('DB_USER', 'root'),
        'PASSWORD': os.environ.get('DB_PASSWORD', ''),
        'HOST': os.environ.get('DB_HOST', 'localhost'),
        'PORT': os.environ.get('DB_PORT', '3306'),
        'CONN_MAX_AGE': int(os.environ.get('DB_CONN_MAX_AGE', '60')),
        'OPTIONS': mysql_options,
    }


DATABASES = {
    'default': _build_database_config(),
}


# Authentication, Session & Cookie Security (OWASP A02 / A05 / A07)

LOGIN_URL = 'login'
LOGIN_REDIRECT_URL = 'dashboard'
LOGOUT_REDIRECT_URL = 'home'

SESSION_ENGINE = 'django.contrib.sessions.backends.db'
SESSION_COOKIE_NAME = 'sessionid'
SESSION_COOKIE_AGE = int(os.environ.get('DJANGO_SESSION_AGE', '1209600'))
SESSION_EXPIRE_AT_BROWSER_CLOSE = False
SESSION_SAVE_EVERY_REQUEST = True
SESSION_COOKIE_HTTPONLY = True
SESSION_COOKIE_SAMESITE = 'Lax'
SESSION_COOKIE_SECURE = _env_bool('DJANGO_SESSION_COOKIE_SECURE', default=not DEBUG)

CSRF_COOKIE_NAME = 'csrftoken'
CSRF_COOKIE_SAMESITE = 'Lax'
CSRF_COOKIE_SECURE = _env_bool('DJANGO_CSRF_COOKIE_SECURE', default=not DEBUG)

SECURE_CONTENT_TYPE_NOSNIFF = True
SECURE_REFERRER_POLICY = 'strict-origin-when-cross-origin'
X_FRAME_OPTIONS = 'DENY'

SECURE_SSL_REDIRECT = _env_bool('DJANGO_SECURE_SSL_REDIRECT', default=not DEBUG)
SECURE_PROXY_SSL_HEADER = ('HTTP_X_FORWARDED_PROTO', 'https')

if not DEBUG:
    SECURE_HSTS_SECONDS = int(os.environ.get('DJANGO_HSTS_SECONDS', '31536000'))
    SECURE_HSTS_INCLUDE_SUBDOMAINS = _env_bool('DJANGO_HSTS_INCLUDE_SUBDOMAINS', default=True)
    SECURE_HSTS_PRELOAD = _env_bool('DJANGO_HSTS_PRELOAD', default=True)
else:
    SECURE_HSTS_SECONDS = 0
    SECURE_HSTS_INCLUDE_SUBDOMAINS = False
    SECURE_HSTS_PRELOAD = False


# Password validation

AUTH_PASSWORD_VALIDATORS = [
    {
        'NAME': 'django.contrib.auth.password_validation.UserAttributeSimilarityValidator',
    },
    {
        'NAME': 'django.contrib.auth.password_validation.MinimumLengthValidator',
        'OPTIONS': {'min_length': 8},
    },
    {
        'NAME': 'django.contrib.auth.password_validation.CommonPasswordValidator',
    },
    {
        'NAME': 'django.contrib.auth.password_validation.NumericPasswordValidator',
    },
]


# Internationalization

LANGUAGE_CODE = 'es-cl'
TIME_ZONE = 'America/Santiago'
USE_I18N = True
USE_TZ = True


# Static files (CSS, JavaScript, Images)

STATIC_URL = '/static/'
STATIC_ROOT = BASE_DIR / 'staticfiles'

if importlib.util.find_spec('whitenoise') is not None:
    STORAGES = {
        'default': {
            'BACKEND': 'django.core.files.storage.FileSystemStorage',
        },
        'staticfiles': {
            'BACKEND': 'whitenoise.storage.CompressedManifestStaticFilesStorage',
        },
    }

DEFAULT_AUTO_FIELD = 'django.db.models.BigAutoField'


# Forensic & Security Audit Logging (ISO/IEC 27001 A.8.15 & Ley 21.459)

LOG_DIR = BASE_DIR / 'logs'
LOG_DIR.mkdir(parents=True, exist_ok=True)

LOGGING = {
    'version': 1,
    'disable_existing_loggers': False,
    'formatters': {
        'forensic': {
            'format': '%(asctime)s | %(levelname)s | %(name)s | %(message)s',
            'datefmt': '%Y-%m-%dT%H:%M:%S%z',
        },
    },
    'handlers': {
        'console': {
            'class': 'logging.StreamHandler',
            'formatter': 'forensic',
        },
        'security_file': {
            'class': 'logging.handlers.RotatingFileHandler',
            'filename': str(LOG_DIR / 'security_audit.log'),
            'maxBytes': 5 * 1024 * 1024,
            'backupCount': 5,
            'encoding': 'utf-8',
            'formatter': 'forensic',
        },
    },
    'loggers': {
        'handred.security': {
            'handlers': ['security_file'] if IS_TEST_RUN else ['console', 'security_file'],
            'level': 'INFO',
            'propagate': False,
        },
    },
}
