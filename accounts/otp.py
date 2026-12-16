"""A9: TOTP (RFC 6238, Google Authenticator) va zaxira kodlar."""
import io
import secrets
import time

import pyotp
import qrcode
import qrcode.image.svg
from django.contrib.auth.hashers import check_password, make_password
from django.utils import timezone

from .models import BackupCode

ISSUER = 'MiniDrive'
BACKUP_CODE_COUNT = 10


def new_secret():
    return pyotp.random_base32()          # 160 bit


def provisioning_uri(user, secret):
    return pyotp.TOTP(secret).provisioning_uri(name=user.email, issuer_name=ISSUER)


def qr_svg(data):
    img = qrcode.make(data, image_factory=qrcode.image.svg.SvgPathImage, box_size=8)
    buf = io.BytesIO()
    img.save(buf)
    return buf.getvalue().decode()


def verify_totp(user, code, secret=None):
    """±1 oraliq (30 s) qabul qilinadi; bir marta ishlatilgan kod qayta qabul qilinmaydi."""
    secret = secret or user.totp_secret
    code = (code or '').strip().replace(' ', '')
    if not secret or not code.isdigit() or len(code) != 6:
        return False
    totp = pyotp.TOTP(secret)
    now_step = int(time.time()) // totp.interval
    for offset in (-1, 0, 1):
        step = now_step + offset
        if secrets.compare_digest(totp.generate_otp(step), code):
            if step <= user.totp_last_step:
                return False                      # replay
            user.totp_last_step = step
            if user.pk:
                user.save(update_fields=['totp_last_step'])
            return True
    return False


def generate_backup_codes(user):
    user.backup_codes.all().delete()
    codes = [f'{secrets.randbelow(10**10):010d}' for _ in range(BACKUP_CODE_COUNT)]
    BackupCode.objects.bulk_create(
        [BackupCode(user=user, code_hash=make_password(c)) for c in codes])
    return [f'{c[:5]}-{c[5:]}' for c in codes]


def use_backup_code(user, code):
    code = (code or '').strip().replace('-', '').replace(' ', '')
    if not code.isdigit() or len(code) != 10:
        return False
    for bc in user.backup_codes.filter(used_at__isnull=True):
        if check_password(code, bc.code_hash):
            bc.used_at = timezone.now()
            bc.save(update_fields=['used_at'])
            return True
    return False
