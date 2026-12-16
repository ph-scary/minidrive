"""Faqat ko'rinish uchun yordamchi filtrlar (xavfsizlik mantiqi yo'q)."""
import re

from django import template

register = template.Library()

EVENT_LABELS = {
    'login_success': 'Tizimga kirish',
    'login_failed': 'Noto‘g‘ri parol yoki kod',
    'login_blocked': 'Kirish bloklandi',
    'account_locked': 'Akkaunt vaqtincha qulflandi',
    'account_unlocked': 'Qulf admin tomonidan ochildi',
    'logout': 'Tizimdan chiqish',
    'logout_all': 'Barcha qurilmalardan chiqish',
    'logout_all_devices': 'Barcha sessiyalar yopildi',
    'session_expired_idle': 'Sessiya tugadi (harakatsizlik)',
    'session_expired_absolute': 'Sessiya tugadi (absolyut muddat)',
    'session_revoked': 'Sessiya yakunlandi',
    'session_terminated_by_admin': 'Sessiyani admin yakunladi',
    'register': 'Ro‘yxatdan o‘tish',
    'email_verify': 'Email tasdiqlash',
    'password_reset_requested': 'Parol tiklash so‘rovi',
    'password_reset': 'Parol tiklandi',
    'password_change': 'Parol o‘zgartirildi',
    'profile_update': 'Profil yangilandi',
    '2fa_enabled': '2FA yoqildi',
    '2fa_disabled': '2FA o‘chirildi',
    '2fa_backup_code_used': 'Zaxira kod ishlatildi',
    '2fa_backup_codes_regenerated': 'Yangi zaxira kodlar',
    'google_login': 'Google orqali kirish',
    'google_link': 'Google bog‘landi',
    'google_unlink': 'Google uzildi',
    'role_change': 'Rol o‘zgarishi',
    'user_blocked': 'Foydalanuvchi bloklandi',
    'user_unblocked': 'Blokdan chiqarildi',
    'permission_denied': 'Ruxsat rad etildi',
    'csrf_rejected': 'CSRF so‘rov rad etildi',
    'open_redirect_blocked': 'Tashqi yo‘naltirish bloklandi',
    'file_upload': 'Fayl yuklandi',
    'file_download': 'Fayl yuklab olindi',
    'file_update': 'Fayl tahrirlandi',
    'file_delete': 'Fayl o‘chirildi',
    'share_link_created': 'Ulashish havolasi yaratildi',
    'share_link_revoked': 'Havola bekor qilindi',
    'share_link_used': 'Havola ishlatildi',
}


@register.filter
def event_label(action):
    return EVENT_LABELS.get(action, action)


@register.filter
def device(user_agent):
    """User-Agent satridan "Chrome · Linux" ko'rinishidagi qisqa nom."""
    ua = user_agent or ''
    for pattern, name in (('Edg/', 'Edge'), ('OPR/', 'Opera'), ('Chrome/', 'Chrome'),
                          ('Firefox/', 'Firefox'), ('Safari/', 'Safari'), ('curl/', 'curl'),
                          ('python', 'Python')):
        if pattern.lower() in ua.lower():
            browser = name
            break
    else:
        browser = ua.split('/')[0][:20] or 'Noma’lum'
    for pattern, name in (('Windows', 'Windows'), ('Android', 'Android'), ('iPhone', 'iOS'),
                          ('iPad', 'iPadOS'), ('Mac OS', 'macOS'), ('Linux', 'Linux')):
        if pattern in ua:
            return f'{browser} · {name}'
    return browser


@register.filter
def initials(name):
    parts = [p for p in re.split(r'[\s@._-]+', name or '') if p]
    return ''.join(p[0] for p in parts[:2]).upper() or '?'


@register.filter
def method_label(method):
    labels = {'password': 'Parol', 'google': 'Google', 'totp': '2FA', 'backup': 'zaxira kod'}
    return ' + '.join(labels.get(part, part) for part in (method or '').split('+'))


@register.filter
def ago(value):
    """"5 daqiqa oldin"; bir daqiqadan kam bo'lsa — "hozirgina"."""
    from django.utils import timezone
    from django.utils.timesince import timesince
    if not value:
        return '—'
    if (timezone.now() - value).total_seconds() < 60:
        return 'hozirgina'
    return f'{timesince(value).split(",")[0]} oldin'


@register.filter
def left(value):
    """Qolgan vaqt — faqat eng katta birlik: "23 soat"."""
    from django.utils.timesince import timeuntil
    return timeuntil(value).split(',')[0] if value else '—'
