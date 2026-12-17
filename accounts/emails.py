"""Email tasdiqlash va parolni tiklash xatlari (SMTP sozlanmagan bo'lsa konsolga chiqadi)."""
import hashlib
import logging
import secrets

from django.conf import settings
from django.core import signing
from django.core.cache import cache
from django.core.mail import send_mail as _django_send_mail
from django.urls import reverse
from django.utils import timezone

from .models import PasswordResetToken

VERIFY_SALT = 'accounts.email-verify'
VERIFY_MAX_AGE = 24 * 60 * 60

logger = logging.getLogger(__name__)


def send_mail(subject, body, from_email, recipients):
    """SMTP xatosi foydalanuvchiga 500 bo'lib chiqmasin: xato logga yoziladi, False qaytadi."""
    try:
        _django_send_mail(subject, body, from_email, recipients)
        return True
    except Exception:
        logger.exception('Xat yuborilmadi: %s', recipients)
        return False


def _url(name, *args):
    return settings.SITE_URL.rstrip('/') + reverse(name, args=args)


def send_verification(user, force=False):
    """Tasdiqlash havolasini yuboradi. Spamga qarshi: bitta akkauntga daqiqasiga ko'pi bilan 1 ta xat.

    Qaytaradi: True — yuborildi, False — kutish vaqti tugamagan yoki SMTP xatosi.
    """
    key = f'verify-mail-sent:{user.pk}'
    if not force and cache.get(key):
        return False
    cache.set(key, 1, settings.EMAIL_VERIFY_RESEND_COOLDOWN)
    token = signing.dumps({'uid': user.pk, 'email': user.email}, salt=VERIFY_SALT)
    return send_mail(
        'MiniDrive: emailni tasdiqlang',
        f'Salom, {user.display_name}!\n\nEmailingizni tasdiqlash uchun havola (24 soat amal qiladi):\n'
        f'{_url("verify_email", token)}\n',
        settings.DEFAULT_FROM_EMAIL, [user.email],
    )


def read_verification(token):
    data = signing.loads(token, salt=VERIFY_SALT, max_age=VERIFY_MAX_AGE)
    return data['uid'], data['email']


def send_already_registered(email):
    send_mail(
        'MiniDrive: ro‘yxatdan o‘tishga urinish',
        'Kimdir shu email bilan ro‘yxatdan o‘tishga urindi. Akkauntingiz allaqachon mavjud.\n'
        f'Parolni unutgan bo‘lsangiz: {_url("password_reset")}\n',
        settings.DEFAULT_FROM_EMAIL, [email],
    )


def send_no_account(email):
    """Parol tiklash so'ralgan, lekin bunday akkaunt yo'q: email egasiga xabar beriladi.

    Saytdagi javob baribir bir xil (email mavjudligi oshkor qilinmaydi). Begona manzillarni
    spam qilmaslik uchun bitta emailga 10 daqiqada ko'pi bilan 1 ta xat.
    """
    key = 'no-account-mail:' + hash_token(email.lower())
    if not cache.add(key, 1, 10 * 60):
        return False
    return send_mail(
        'MiniDrive: parolni tiklash so‘rovi',
        'Kimdir shu email uchun MiniDrive’da parolni tiklashni so‘radi, lekin bu email bilan '
        'akkaunt topilmadi.\n\n'
        f'Ro‘yxatdan o‘tish: {_url("register")}\n\n'
        'Agar siz so‘ramagan bo‘lsangiz, bu xatni e’tiborsiz qoldiring.\n',
        settings.DEFAULT_FROM_EMAIL, [email],
    )


def hash_token(raw):
    return hashlib.sha256(raw.encode()).hexdigest()


def create_reset_token(user):
    """A10: oldingi tokenlar bekor qilinadi; yangi token faqat xesh ko'rinishida saqlanadi."""
    user.reset_tokens.filter(used_at__isnull=True).update(used_at=timezone.now())
    raw = secrets.token_urlsafe(32)
    PasswordResetToken.objects.create(
        user=user, token_hash=hash_token(raw),
        expires_at=timezone.now() + settings.PASSWORD_RESET_TOKEN_TTL,
    )
    return raw


def send_reset(user, raw_token):
    minutes = int(settings.PASSWORD_RESET_TOKEN_TTL.total_seconds() // 60)
    send_mail(
        'MiniDrive: parolni tiklash',
        f'Parolni tiklash havolasi ({minutes} daqiqa amal qiladi, bir marta ishlatiladi):\n'
        f'{_url("password_reset_confirm", raw_token)}\n\n'
        'Agar siz so‘ramagan bo‘lsangiz, bu xatni e’tiborsiz qoldiring.\n',
        settings.DEFAULT_FROM_EMAIL, [user.email],
    )


def find_reset_token(raw):
    token = PasswordResetToken.objects.select_related('user').filter(token_hash=hash_token(raw)).first()
    if token and token.is_valid() and token.user.is_active:
        return token
    return None
