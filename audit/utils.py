"""Audit jurnaliga yozish yordamchilari (D1, D2)."""
import json
import logging

from django.conf import settings

from .models import AuditLog

logger = logging.getLogger('audit')

# D2: bu kalitlar hech qachon jurnalga tushmaydi
SENSITIVE_KEYS = {
    'password', 'password1', 'password2', 'new_password', 'old_password',
    'token', 'id_token', 'access_token', 'refresh_token', 'code', 'code_verifier',
    'secret', 'client_secret', 'totp', 'otp', 'backup_code', 'csrfmiddlewaretoken',
    'state', 'nonce', 'sessionid', 'session_key',
}


def get_client_ip(request):
    """Mijozning IP manzili.

    Odatda REMOTE_ADDR olinadi; X-Forwarded-For'ga ishonilmaydi (uni mijoz soxtalashtirishi oson).
    Hosting proksisi ortida (PythonAnywhere) REMOTE_ADDR — proksining manzili, shuning uchun faqat
    .env da CLIENT_IP_HEADER ko'rsatilsa, proksi O'ZI qo'yadigan sarlavha (X-Real-IP) o'qiladi."""
    if request is None:
        return None
    header = settings.CLIENT_IP_HEADER
    if header:
        ip = request.META.get(header, '').split(',')[0].strip()
        if ip:
            return ip
    return request.META.get('REMOTE_ADDR')


def sanitize(details):
    clean = {}
    for key, value in (details or {}).items():
        if key.lower() in SENSITIVE_KEYS:
            clean[key] = '***'
        elif isinstance(value, dict):
            clean[key] = sanitize(value)
        else:
            clean[key] = value if isinstance(value, (int, float, bool, type(None))) else str(value)[:300]
    return clean


def log_event(request, action, result, user=None, target='', email='', **details):
    if user is None and request is not None and getattr(request, 'user', None) is not None \
            and request.user.is_authenticated:
        user = request.user
    entry = AuditLog.objects.create(
        user=user,
        actor_email=(email or getattr(user, 'email', '') or '')[:254],
        ip=get_client_ip(request),
        action=action,
        result=result,
        target=str(target)[:255],
        details=sanitize(details),
    )
    logger.info(json.dumps({
        'action': entry.action, 'result': entry.result, 'user_id': entry.user_id,
        'email': entry.actor_email, 'ip': entry.ip, 'target': entry.target, 'details': entry.details,
        # Zanjir xeshi faylga ham yoziladi: bazadan oxirgi yozuvlar o'chirilsa, fayl bilan solishtirib aniqlanadi
        'id': entry.pk, 'hash': entry.hash,
    }, ensure_ascii=False))
    return entry
