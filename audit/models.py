import hashlib
import json

from django.conf import settings
from django.db import models, transaction
from django.utils import timezone

GENESIS_HASH = '0' * 64


class AuditLog(models.Model):
    """D1: xavfsizlik hodisalari jurnali. Faqat qo'shish mumkin (append-only).

    Har bir yozuv oldingi yozuvning xeshini o'z ichiga oladi (xesh-zanjir):
        hash_n = SHA-256(hash_{n-1} || yozuv_n maydonlari)
    Bazada biror yozuv to'g'ridan-to'g'ri (SQL orqali) o'zgartirilsa yoki o'chirilsa,
    zanjir uziladi va verify_chain() aynan qaysi yozuvdan buzilganini ko'rsatadi.
    """

    RESULT_SUCCESS = 'success'
    RESULT_FAILURE = 'failure'
    RESULT_DENIED = 'denied'
    RESULT_CHOICES = [
        (RESULT_SUCCESS, 'Muvaffaqiyatli'),
        (RESULT_FAILURE, 'Muvaffaqiyatsiz'),
        (RESULT_DENIED, 'Rad etildi'),
    ]

    timestamp = models.DateTimeField(default=timezone.now, db_index=True)
    user = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True,
                             on_delete=models.SET_NULL, related_name='+')
    actor_email = models.CharField(max_length=254, blank=True)
    ip = models.GenericIPAddressField(null=True, blank=True)
    action = models.CharField(max_length=64, db_index=True)
    result = models.CharField(max_length=16, choices=RESULT_CHOICES)
    target = models.CharField(max_length=255, blank=True)
    details = models.JSONField(default=dict, blank=True)
    prev_hash = models.CharField(max_length=64, blank=True, editable=False)
    hash = models.CharField(max_length=64, blank=True, editable=False)

    class Meta:
        ordering = ['-timestamp', '-id']

    def save(self, *args, **kwargs):
        if self.pk is not None:
            raise PermissionError('Audit yozuvini o‘zgartirish taqiqlangan')
        with transaction.atomic():
            super().save(*args, **kwargs)
            # Xesh bazaga yozilgan (normallashtirilgan) qiymatlardan hisoblanadi
            stored = AuditLog.objects.get(pk=self.pk)
            last = (AuditLog.objects.filter(pk__lt=self.pk).exclude(hash='')
                    .order_by('-pk').values_list('hash', flat=True).first())
            self.prev_hash = last or GENESIS_HASH
            self.hash = compute_hash(self.prev_hash, stored)
            AuditLog.objects.filter(pk=self.pk).update(prev_hash=self.prev_hash, hash=self.hash)

    def delete(self, *args, **kwargs):
        raise PermissionError('Audit yozuvini o‘chirish taqiqlangan')

    def __str__(self):
        return f'{self.timestamp:%Y-%m-%d %H:%M:%S} {self.action} {self.result}'


def canonical(entry):
    """Xeshlanadigan maydonlar — kalitlari tartiblangan JSON ko'rinishida."""
    return json.dumps({
        'id': entry.pk,
        'ts': entry.timestamp.isoformat(),
        'user_id': entry.user_id,
        'email': entry.actor_email,
        'ip': entry.ip,
        'action': entry.action,
        'result': entry.result,
        'target': entry.target,
        'details': entry.details,
    }, sort_keys=True, ensure_ascii=False, separators=(',', ':'))


def compute_hash(prev_hash, entry):
    return hashlib.sha256((prev_hash + canonical(entry)).encode()).hexdigest()


def verify_chain():
    """Zanjirni boshidan oxirigacha tekshiradi.
    Qaytaradi: {'ok': bool, 'count': int, 'broken_at': id yoki None}."""
    prev = GENESIS_HASH
    count = 0
    for entry in AuditLog.objects.order_by('pk').iterator():
        count += 1
        if entry.prev_hash != prev or entry.hash != compute_hash(prev, entry):
            return {'ok': False, 'count': count, 'broken_at': entry.pk}
        prev = entry.hash
    return {'ok': True, 'count': count, 'broken_at': None}
