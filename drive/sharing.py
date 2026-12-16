"""Variantning o'ziga xos vazifasi: muddatli ulashish havolasi (imzolangan token, 24 soat).

Token tuzilishi:   base64url(payload) "." base64url(HMAC-SHA256(SHARE_LINK_SECRET, payload))
payload:           "v1|<link_id>|<file_id>|<expires_unix>"

Tekshiruv tartibi (verify_token):
  1. Format to'g'ri;
  2. Imzo — hmac.compare_digest (vaqt bo'yicha bir xil taqqoslash);
  3. Muddat — expires > hozir;
  4. Muddat 24 soatdan oshmaydi (expires − created ≤ 24 soat);
  5. Bazadagi ShareLink: mavjud, bekor qilinmagan, file_id va expires mos keladi;
  6. Fayl hali mavjud.
Imzo kaliti SECRET_KEY dan alohida — uni almashtirish barcha havolalarni bekor qiladi.
"""
import base64
import hashlib
import hmac
from datetime import datetime, timedelta
from datetime import timezone as dt_timezone

from django.conf import settings
from django.utils import timezone

from .models import ShareLink

VERSION = 'v1'


class InvalidShareToken(Exception):
    pass


def _b64e(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b'=').decode('ascii')


def _b64d(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + '=' * (-len(text) % 4))


def _sign(payload: bytes) -> bytes:
    return hmac.new(settings.SHARE_LINK_SECRET.encode(), payload, hashlib.sha256).digest()


def make_token(link: ShareLink) -> str:
    expires = int(link.expires_at.timestamp())
    payload = f'{VERSION}|{link.pk}|{link.file_id}|{expires}'.encode()
    return f'{_b64e(payload)}.{_b64e(_sign(payload))}'


def create_link(file, user, hours):
    hours = max(1, min(int(hours), int(settings.SHARE_LINK_MAX_AGE.total_seconds() // 3600)))
    now = timezone.now().replace(microsecond=0)
    link = ShareLink.objects.create(file=file, created_by=user, expires_at=now + timedelta(hours=hours))
    return link, make_token(link)


def verify_token(token: str) -> ShareLink:
    try:
        payload_b64, sig_b64 = token.split('.')
        payload = _b64d(payload_b64)
        signature = _b64d(sig_b64)
    except (ValueError, TypeError):
        raise InvalidShareToken('format')

    if not hmac.compare_digest(signature, _sign(payload)):
        raise InvalidShareToken('signature')

    try:
        version, link_id, file_id, expires = payload.decode().split('|')
        expires = int(expires)
    except (ValueError, UnicodeDecodeError):
        raise InvalidShareToken('payload')
    if version != VERSION:
        raise InvalidShareToken('version')

    expires_at = datetime.fromtimestamp(expires, tz=dt_timezone.utc)
    if expires_at <= timezone.now():
        raise InvalidShareToken('expired')

    link = ShareLink.objects.select_related('file').filter(pk=link_id).first()
    if link is None:
        raise InvalidShareToken('unknown_link')
    if link.revoked_at is not None:
        raise InvalidShareToken('revoked')
    if str(link.file_id) != file_id or int(link.expires_at.timestamp()) != expires:
        raise InvalidShareToken('mismatch')
    if link.expires_at - link.created_at > settings.SHARE_LINK_MAX_AGE + timedelta(seconds=1):
        raise InvalidShareToken('too_long')
    return link
