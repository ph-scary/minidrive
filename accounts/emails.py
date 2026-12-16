"""Email tasdiqlash va parolni tiklash xatlari (demo rejimida konsolga chiqadi)."""
import hashlib
import secrets

from django.conf import settings
from django.core import signing
from django.core.mail import send_mail
from django.urls import reverse
from django.utils import timezone

from .models import PasswordResetToken

VERIFY_SALT = 'accounts.email-verify'
VERIFY_MAX_AGE = 24 * 60 * 60


def _url(name, *args):
    return settings.SITE_URL.rstrip('/') + reverse(name, args=args)


def send_verification(user):
    token = signing.dumps({'uid': user.pk, 'email': user.email}, salt=VERIFY_SALT)
    send_mail(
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
