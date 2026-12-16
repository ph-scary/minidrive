"""Autentifikatsiya yadrosi: brute-force himoyasi (A8), sessiya ochish (B2) va yopish (B4),
xavfsiz yo'naltirish (T10)."""
import math
import time

from django.conf import settings
from django.contrib.auth import login, logout
from django.contrib.auth.hashers import make_password
from django.contrib.sessions.models import Session
from django.core.cache import cache
from django.utils import timezone
from django.utils.http import url_has_allowed_host_and_scheme

from audit.utils import get_client_ip, log_event

from .models import User, UserSession

BACKEND = 'django.contrib.auth.backends.ModelBackend'
PENDING_2FA_TTL = 5 * 60   # parol to'g'ri kiritilgandan keyin 2FA kodi uchun 5 daqiqa


# ---------------------------------------------------------------------------
# A8: brute-force himoyasi
# ---------------------------------------------------------------------------
def _ip_key(request):
    return f'login-fail-ip:{get_client_ip(request)}'


def _email_key(email):
    return f'login-fail-email:{email.lower()}'


def ip_is_blocked(request):
    return cache.get(_ip_key(request), 0) >= settings.IP_MAX_FAILURES


def lockout_duration(failures):
    """N-xato urinish uchun bloklash muddati (bosqichma-bosqich oshadi), bloklanmasa None."""
    if failures < settings.LOGIN_MAX_FAILURES:
        return None
    steps = settings.LOGIN_LOCKOUT_STEPS
    return steps[min(failures - settings.LOGIN_MAX_FAILURES, len(steps) - 1)]


def lock_remaining(email, user):
    """Bloklash tugashiga qolgan soniyalar (0 — bloklanmagan). Mavjud foydalanuvchi uchun
    bazadagi locked_until, mavjud bo'lmagan email uchun kesh tekshiriladi: ikkala holatda ham
    bir xil sxema va xabar — email mavjudligi oshkor bo'lmaydi."""
    if user is not None:
        until = user.locked_until.timestamp() if user.locked_until else 0
    else:
        until = (cache.get(_email_key(email)) or {}).get('until', 0)
    return max(0, math.ceil(until - time.time()))


def is_locked(email, user):
    return lock_remaining(email, user) > 0


def register_failure(request, email, user, reason):
    ip_key = _ip_key(request)
    cache.add(ip_key, 0, int(settings.IP_LOCKOUT.total_seconds()))
    cache.incr(ip_key)

    if user is None:
        key = _email_key(email)
        state = cache.get(key) or {'count': 0, 'until': 0}
        state['count'] += 1
        duration = lockout_duration(state['count'])
        if duration:
            state['until'] = time.time() + duration.total_seconds()
        cache.set(key, state, int(settings.UNKNOWN_EMAIL_FAILURE_TTL.total_seconds()))
        log_event(request, 'login_failed', 'failure', email=email, reason=reason)
        return

    user.failed_login_count += 1
    duration = lockout_duration(user.failed_login_count)
    if duration:
        user.locked_until = timezone.now() + duration
    user.save(update_fields=['failed_login_count', 'locked_until'])
    log_event(request, 'login_failed', 'failure', user=user, reason=reason,
              attempt=user.failed_login_count)
    if duration:
        log_event(request, 'account_locked', 'denied', user=user,
                  attempt=user.failed_login_count, seconds=int(duration.total_seconds()))


def format_wait(seconds):
    """45 -> '45 soniya', 61 -> '2 daqiqa' (yuqoriga yaxlitlanadi)."""
    if seconds < 60:
        return f'{seconds} soniya'
    return f'{math.ceil(seconds / 60)} daqiqa'


def reset_failures(user):
    if user.failed_login_count or user.locked_until:
        user.failed_login_count = 0
        user.locked_until = None
        user.save(update_fields=['failed_login_count', 'locked_until'])


def check_password_constant_time(user, password):
    """Foydalanuvchi mavjud bo'lmasa ham Argon2 hisoblanadi — javob vaqtidan email
    mavjudligini aniqlab bo'lmaydi."""
    if user is None or not user.has_usable_password():
        make_password(password)
        return False
    return user.check_password(password)


# ---------------------------------------------------------------------------
# B2: sessiya ochish
# ---------------------------------------------------------------------------
def start_pending_2fa(request, user, method, next_url=''):
    """Parol/Google bosqichi o'tdi, lekin hali tizimga kiritilmaydi — TOTP kutiladi."""
    request.session.cycle_key()
    request.session['pending_2fa'] = {
        'user_id': user.pk, 'method': method, 'next': next_url, 'started': int(time.time()),
    }


def get_pending_2fa(request):
    data = request.session.get('pending_2fa')
    if not data or time.time() - data['started'] > PENDING_2FA_TTL:
        request.session.pop('pending_2fa', None)
        return None, None
    user = User.objects.filter(pk=data['user_id'], is_active=True).first()
    return user, data


def complete_login(request, user, method):
    request.session.pop('pending_2fa', None)
    old_key = request.session.session_key

    # B2: session fixation'ga qarshi — kirishdan oldingi sessiya ID bekor qilinadi,
    # ma'lumotlar yangi ID ostiga ko'chiriladi. django.contrib.auth.login() ham cycle_key()
    # chaqiradi; bu yerda aniq ko'rinishi uchun alohida yozilgan.
    request.session.cycle_key()
    login(request, user, backend=BACKEND)
    assert request.session.session_key != old_key or old_key is None

    now = int(time.time())
    request.session['auth_time'] = now           # B3: absolyut muddat hisobi
    request.session['last_activity'] = now       # B3: harakatsizlik hisobi
    request.session['auth_method'] = method
    request.session.save()

    UserSession.objects.create(
        user=user,
        session_key=request.session.session_key,
        ip=get_client_ip(request),
        user_agent=request.META.get('HTTP_USER_AGENT', '')[:300],
        auth_method=method,
    )
    reset_failures(user)
    log_event(request, 'login_success', 'success', user=user, method=method)


# ---------------------------------------------------------------------------
# B4: sessiyani server tomonida bekor qilish
# ---------------------------------------------------------------------------
def logout_current(request, reason='logout'):
    user = request.user if request.user.is_authenticated else None
    key = request.session.session_key
    if key:
        UserSession.objects.filter(session_key=key).delete()
    logout(request)      # session.flush(): bazadagi yozuv o'chiriladi, cookie yaroqsiz bo'ladi
    if user is not None:
        log_event(request, reason, 'success', user=user)


def terminate_sessions(user, except_key=None):
    """Foydalanuvchining barcha (yoki bittasidan tashqari) sessiyalarini bazadan o'chiradi."""
    qs = UserSession.objects.filter(user=user)
    if except_key:
        qs = qs.exclude(session_key=except_key)
    keys = list(qs.values_list('session_key', flat=True))
    Session.objects.filter(session_key__in=keys).delete()
    qs.delete()
    return len(keys)


def active_sessions(user=None):
    """Muddati o'tmagan sessiyalar (eskilari tozalanadi)."""
    alive = Session.objects.filter(expire_date__gt=timezone.now()).values_list('session_key', flat=True)
    UserSession.objects.exclude(session_key__in=alive).delete()
    qs = UserSession.objects.select_related('user')
    return qs.filter(user=user) if user else qs


# ---------------------------------------------------------------------------
# T10: open redirect'ga qarshi
# ---------------------------------------------------------------------------
def safe_next(request, url, default='dashboard'):
    from django.urls import reverse
    if url and url_has_allowed_host_and_scheme(
            url, allowed_hosts={request.get_host()}, require_https=request.is_secure()):
        return url
    if url:
        log_event(request, 'open_redirect_blocked', 'denied', target=url[:255])
    return reverse(default)
