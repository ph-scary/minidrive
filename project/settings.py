"""
"Bulutli fayl ombori (mini Google Drive)" — 19-variant.
Foydalanishlarni boshqarish fani, individual loyiha.

Maxfiy qiymatlar (SECRET_KEY, Google client_secret, ulashish kaliti) kodda emas,
.env faylida saqlanadi (D2 talabi). Namuna: .env.example
"""

import os
import sys
from datetime import timedelta
from pathlib import Path

from django.core.exceptions import ImproperlyConfigured
from django.utils.csp import CSP

BASE_DIR = Path(__file__).resolve().parent.parent


def _load_env(path):
    """.env faylini o'qiydi (KEY=VALUE). Mavjud muhit o'zgaruvchilari ustun turadi."""
    if not path.exists():
        return
    for line in path.read_text(encoding='utf-8').splitlines():
        line = line.strip()
        if not line or line.startswith('#') or '=' not in line:
            continue
        key, value = line.split('=', 1)
        os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))


_load_env(BASE_DIR / '.env')


def env(name, default=None, required=False):
    value = os.environ.get(name, default)
    if required and not value:
        raise ImproperlyConfigured(f'{name} .env faylida ko‘rsatilmagan (.env.example ga qarang)')
    return value


def env_bool(name, default=False):
    return str(env(name, str(default))).lower() in ('1', 'true', 'yes', 'on')


SECRET_KEY = env('DJANGO_SECRET_KEY', required=True)
DEBUG = env_bool('DJANGO_DEBUG', False)
ALLOWED_HOSTS = [h.strip() for h in env('DJANGO_ALLOWED_HOSTS', 'localhost,127.0.0.1').split(',') if h.strip()]

INSTALLED_APPS = [
    'django.contrib.auth',
    'django.contrib.contenttypes',
    'django.contrib.sessions',
    'django.contrib.messages',
    'django.contrib.staticfiles',
    'audit',
    'accounts',
    'drive',
    'panel',
]

MIDDLEWARE = [
    'django.middleware.security.SecurityMiddleware',
    'django.middleware.csp.ContentSecurityPolicyMiddleware',
    'django.contrib.sessions.middleware.SessionMiddleware',
    'django.middleware.common.CommonMiddleware',
    'django.middleware.csrf.CsrfViewMiddleware',
    'django.contrib.auth.middleware.AuthenticationMiddleware',
    'django.contrib.messages.middleware.MessageMiddleware',
    # B3/B4: sessiya muddati va server tomonida bekor qilingan sessiyalarni tekshirish
    'accounts.middleware.SessionSecurityMiddleware',
    # C2: "deny by default" — @login_not_required bo'lmagan har bir view login talab qiladi
    'django.contrib.auth.middleware.LoginRequiredMiddleware',
    'django.middleware.clickjacking.XFrameOptionsMiddleware',
]

ROOT_URLCONF = 'project.urls'

TEMPLATES = [
    {
        'BACKEND': 'django.template.backends.django.DjangoTemplates',
        'DIRS': [BASE_DIR / 'templates'],
        'APP_DIRS': True,
        'OPTIONS': {
            'context_processors': [
                'django.template.context_processors.request',
                'django.contrib.auth.context_processors.auth',
                'django.contrib.messages.context_processors.messages',
                'django.template.context_processors.csp',
            ],
        },
    },
]

WSGI_APPLICATION = 'project.wsgi.application'

DATABASES = {
    'default': {
        'ENGINE': 'django.db.backends.sqlite3',
        'NAME': BASE_DIR / 'db.sqlite3',
    }
}

# ---------------------------------------------------------------------------
# A. Autentifikatsiya
# ---------------------------------------------------------------------------
AUTH_USER_MODEL = 'accounts.User'
LOGIN_URL = 'login'
LOGIN_REDIRECT_URL = 'dashboard'

# A2: Argon2id birinchi o'rinda — yangi parollar faqat Argon2id bilan xeshlanadi.
PASSWORD_HASHERS = [
    'accounts.hashers.StrongArgon2PasswordHasher',
]

# A3: parol siyosati
AUTH_PASSWORD_VALIDATORS = [
    {'NAME': 'django.contrib.auth.password_validation.MinimumLengthValidator',
     'OPTIONS': {'min_length': 10}},
    {'NAME': 'django.contrib.auth.password_validation.CommonPasswordValidator'},
    {'NAME': 'accounts.validators.LocalCommonPasswordValidator'},
    {'NAME': 'django.contrib.auth.password_validation.UserAttributeSimilarityValidator',
     'OPTIONS': {'user_attributes': ('email', 'full_name')}},
    {'NAME': 'django.contrib.auth.password_validation.NumericPasswordValidator'},
]

# A8: brute-force himoyasi
LOGIN_MAX_FAILURES = 5                      # shuncha ketma-ket xato urinishdan keyin bloklanadi
# Bosqichma-bosqich oshib boruvchi bloklash: 5-xato -> 30 s, 6-xato -> 1 daq, 7-xato -> 5 daq,
# 8-xato va undan keyin -> 15 daq. Hisoblagich faqat muvaffaqiyatli kirishda nolga tushadi.
LOGIN_LOCKOUT_STEPS = (
    timedelta(seconds=30),
    timedelta(minutes=1),
    timedelta(minutes=5),
    timedelta(minutes=15),
)
UNKNOWN_EMAIL_FAILURE_TTL = timedelta(hours=24)   # mavjud bo'lmagan email hisoblagichi keshda shuncha turadi
IP_MAX_FAILURES = 20                        # bitta IP dan IP_LOCKOUT oralig'ida
IP_LOCKOUT = timedelta(minutes=15)

# A10: parolni tiklash tokeni muddati
PASSWORD_RESET_TOKEN_TTL = timedelta(minutes=15)

# A4–A6: Google OAuth 2.0 / OpenID Connect
GOOGLE_CLIENT_ID = env('GOOGLE_CLIENT_ID', '')
GOOGLE_CLIENT_SECRET = env('GOOGLE_CLIENT_SECRET', '')
GOOGLE_REDIRECT_URI = env('GOOGLE_REDIRECT_URI', 'http://localhost:8000/auth/google/callback')

# ---------------------------------------------------------------------------
# B. Sessiya
# ---------------------------------------------------------------------------
SESSION_ENGINE = 'django.contrib.sessions.backends.db'   # server tomonida saqlanadi
SESSION_COOKIE_HTTPONLY = True                            # B1: JS o'qiy olmaydi (XSS)
SESSION_COOKIE_SECURE = env_bool('COOKIE_SECURE', True)   # B1: faqat HTTPS (localhost istisno)
SESSION_COOKIE_SAMESITE = 'Lax'                           # B1: CSRF'ga qarshi
SESSION_COOKIE_AGE = 8 * 60 * 60                          # cookie umri
SESSION_EXPIRE_AT_BROWSER_CLOSE = True
SESSION_IDLE_TIMEOUT = 15 * 60                            # B3: harakatsizlik — 15 daqiqa
SESSION_ABSOLUTE_TIMEOUT = 8 * 60 * 60                    # B3: absolyut muddat — 8 soat

CSRF_COOKIE_HTTPONLY = True
CSRF_COOKIE_SECURE = SESSION_COOKIE_SECURE
CSRF_COOKIE_SAMESITE = 'Lax'
CSRF_FAILURE_VIEW = 'audit.views.csrf_failure'

# Qo'shimcha HTTP xavfsizlik sarlavhalari
SECURE_CONTENT_TYPE_NOSNIFF = True

# Hosting (PythonAnywhere) HTTPS'ni proksida tugatadi va so'rovni ichkariga HTTP bilan uzatadi.
# BEHIND_PROXY=True bo'lsa: proksi qo'ygan X-Forwarded-Proto ga ishoniladi (request.is_secure()),
# mijoz IP manzili esa X-Real-IP sarlavhasidan olinadi (audit/utils.get_client_ip).
BEHIND_PROXY = env_bool('BEHIND_PROXY', False)
if BEHIND_PROXY:
    SECURE_PROXY_SSL_HEADER = ('HTTP_X_FORWARDED_PROTO', 'https')
CLIENT_IP_HEADER = env('CLIENT_IP_HEADER', 'HTTP_X_REAL_IP' if BEHIND_PROXY else '')
SECURE_SSL_REDIRECT = env_bool('SECURE_SSL_REDIRECT', False)           # HTTP -> HTTPS
SECURE_HSTS_SECONDS = int(env('SECURE_HSTS_SECONDS', '0'))             # serverda: 3600 dan boshlash
SECURE_REFERRER_POLICY = 'same-origin'
X_FRAME_OPTIONS = 'DENY'
SECURE_CSP = {
    'default-src': [CSP.SELF],
    'img-src': [CSP.SELF, 'data:'],
    'style-src': [CSP.SELF],
    'script-src': [CSP.SELF],
    'form-action': [CSP.SELF, 'https://accounts.google.com'],
    'frame-ancestors': [CSP.NONE],
    'object-src': [CSP.NONE],
    'base-uri': [CSP.SELF],
}

# ---------------------------------------------------------------------------
# Fayllar va ulashish havolasi (variantning o'ziga xos vazifasi)
# ---------------------------------------------------------------------------
# Fayllar public papkada EMAS — faqat ruxsat tekshiruvidan o'tgan view orqali beriladi.
FILE_STORAGE_DIR = BASE_DIR / 'storage'
MAX_UPLOAD_SIZE = 20 * 1024 * 1024          # 20 MB
DATA_UPLOAD_MAX_MEMORY_SIZE = MAX_UPLOAD_SIZE
FILE_UPLOAD_MAX_MEMORY_SIZE = 2 * 1024 * 1024

SHARE_LINK_SECRET = env('SHARE_LINK_SECRET', required=True)   # alohida HMAC kaliti
SHARE_LINK_MAX_AGE = timedelta(hours=24)

# ---------------------------------------------------------------------------
LANGUAGE_CODE = 'uz'
TIME_ZONE = 'Asia/Tashkent'
USE_I18N = True
USE_TZ = True

STATIC_URL = 'static/'
STATICFILES_DIRS = [BASE_DIR / 'static']
STATIC_ROOT = BASE_DIR / 'staticfiles'      # serverda: python manage.py collectstatic

DEFAULT_AUTO_FIELD = 'django.db.models.BigAutoField'

# Xatlar (email tasdiqlash, parol tiklash).
# EMAIL_HOST_USER berilsa — haqiqiy SMTP (masalan Gmail + "App password"), aks holda konsolga chiqadi.
_smtp_user = env('EMAIL_HOST_USER', '')
if _smtp_user:
    MAILERS = {
        'default': {
            'BACKEND': 'django.core.mail.backends.smtp.EmailBackend',
            'OPTIONS': {
                'host': env('EMAIL_HOST', 'smtp.gmail.com'),
                'port': int(env('EMAIL_PORT', '587')),
                'username': _smtp_user,
                'password': env('EMAIL_HOST_PASSWORD', required=True),
                'use_tls': True,
                'timeout': 15,
            },
        },
    }
else:
    MAILERS = {'default': {'BACKEND': 'django.core.mail.backends.console.EmailBackend'}}
DEFAULT_FROM_EMAIL = env('DEFAULT_FROM_EMAIL', f'MiniDrive <{_smtp_user}>' if _smtp_user
                         else 'noreply@minidrive.local')
EMAIL_VERIFY_RESEND_COOLDOWN = 60   # soniya: tasdiqlash xatini qayta yuborish oralig'i
SITE_URL = env('SITE_URL', 'http://localhost:8000')

# D1: audit jurnali — jadvalga va logs/audit.log fayliga yoziladi
(BASE_DIR / 'logs').mkdir(exist_ok=True)
LOGGING = {
    'version': 1,
    'disable_existing_loggers': False,
    'formatters': {
        'audit': {'format': '%(asctime)s %(message)s'},
    },
    'handlers': {
        'audit_file': {
            'class': 'logging.FileHandler',
            'filename': BASE_DIR / 'logs' / 'audit.log',
            'formatter': 'audit',
            'encoding': 'utf-8',
        },
    },
    'loggers': {
        'audit': {'handlers': ['audit_file'], 'level': 'INFO', 'propagate': False},
    },
}

# Testlar vaqtinchalik test bazasiga yozadi; haqiqiy logs/audit.log fayli soxta
# test yozuvlari bilan ifloslanmasligi uchun test paytida fayl handleri o'chiriladi.
TESTING = len(sys.argv) > 1 and sys.argv[1] == 'test'
if TESTING:
    LOGGING['handlers']['audit_file'] = {'class': 'logging.NullHandler'}
