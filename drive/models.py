import uuid

from django.conf import settings
from django.db import models

from accounts.models import Role


class File(models.Model):
    """Obyekt (resurs). Fayl diskda tasodifiy nom bilan, public bo'lmagan papkada saqlanadi."""
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    owner = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name='owned_files')
    name = models.CharField('Nomi', max_length=255)
    description = models.TextField('Izoh', blank=True, max_length=2000)
    size = models.PositiveBigIntegerField(default=0)
    content_type = models.CharField(max_length=100, default='application/octet-stream')
    storage_name = models.CharField(max_length=64, unique=True, editable=False)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    updated_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True,
                                   on_delete=models.SET_NULL, related_name='+')

    class Meta:
        ordering = ['-updated_at']

    def __str__(self):
        return self.name

    @property
    def path(self):
        return settings.FILE_STORAGE_DIR / self.storage_name


class FileAccess(models.Model):
    """Foydalanuvchining aniq bir fayldagi roli: owner / editor / viewer."""
    file = models.ForeignKey(File, on_delete=models.CASCADE, related_name='accesses')
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name='file_accesses')
    role = models.ForeignKey(Role, on_delete=models.PROTECT, limit_choices_to={'scope': Role.SCOPE_FILE})
    granted_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True,
                                   on_delete=models.SET_NULL, related_name='+')
    granted_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        unique_together = ('file', 'user')


class ShareLink(models.Model):
    """Variantning o'ziga xos vazifasi: muddatli (≤ 24 soat) ulashish havolasi.
    Tokenning o'zi bazada saqlanmaydi — u HMAC imzosi orqali tekshiriladi."""
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    file = models.ForeignKey(File, on_delete=models.CASCADE, related_name='share_links')
    created_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name='+')
    created_at = models.DateTimeField(auto_now_add=True)
    expires_at = models.DateTimeField()
    revoked_at = models.DateTimeField(null=True, blank=True)
    use_count = models.PositiveIntegerField(default=0)
    last_used_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ['-created_at']
