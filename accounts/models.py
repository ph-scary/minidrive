from django.contrib.auth.base_user import AbstractBaseUser, BaseUserManager
from django.db import models
from django.utils import timezone


class UserManager(BaseUserManager):
    def create_user(self, email, password=None, **extra):
        if not email:
            raise ValueError('Email majburiy')
        user = self.model(email=self.normalize_email(email).lower(), **extra)
        if password:
            user.set_password(password)          # A2: Argon2id xesh
        else:
            user.set_unusable_password()         # faqat Google orqali kiradigan akkaunt
        user.save(using=self._db)
        return user


class User(AbstractBaseUser):
    """Foydalanuvchi (subyekt). Login sifatida email ishlatiladi."""

    email = models.EmailField('Email', unique=True)
    full_name = models.CharField('To‘liq ism', max_length=150, blank=True)
    is_active = models.BooleanField('Faol', default=True)   # admin bloklasa False
    email_verified = models.BooleanField('Email tasdiqlangan', default=False)
    date_joined = models.DateTimeField(default=timezone.now)

    # A4/A7: Google akkaunti bilan bog'lash (OIDC "sub" — o'zgarmas identifikator)
    google_sub = models.CharField(max_length=255, unique=True, null=True, blank=True)

    # A8: brute-force himoyasi
    failed_login_count = models.PositiveIntegerField(default=0)
    locked_until = models.DateTimeField(null=True, blank=True)

    # A9: TOTP 2FA
    totp_secret = models.CharField(max_length=64, blank=True)
    totp_enabled = models.BooleanField(default=False)
    totp_last_step = models.BigIntegerField(default=0)       # kodni qayta ishlatishga qarshi

    objects = UserManager()

    USERNAME_FIELD = 'email'
    EMAIL_FIELD = 'email'
    REQUIRED_FIELDS = []

    class Meta:
        verbose_name = 'Foydalanuvchi'
        verbose_name_plural = 'Foydalanuvchilar'

    def __str__(self):
        return self.email

    @property
    def display_name(self):
        return self.full_name or self.email

    def is_locked(self):
        return bool(self.locked_until and self.locked_until > timezone.now())

    # --- tizim rollari (RBAC) ---
    def system_role_codes(self):
        return set(self.system_roles.values_list('role__code', flat=True))

    def has_system_perm(self, perm_code):
        return RolePermission.objects.filter(
            role__userrole__user=self, role__scope=Role.SCOPE_SYSTEM, permission__code=perm_code,
        ).exists()

    @property
    def is_admin(self):
        return 'admin' in self.system_role_codes()


# ---------------------------------------------------------------------------
# RBAC: rollar, ruxsatlar va ularning matritsasi bazada saqlanadi (C1)
# ---------------------------------------------------------------------------
class Role(models.Model):
    SCOPE_SYSTEM = 'system'   # butun tizim bo'yicha: user, admin
    SCOPE_FILE = 'file'       # fayl darajasida: owner, editor, viewer
    SCOPE_CHOICES = [(SCOPE_SYSTEM, 'Tizim'), (SCOPE_FILE, 'Fayl')]

    code = models.CharField(max_length=32, unique=True)
    name = models.CharField(max_length=64)
    scope = models.CharField(max_length=16, choices=SCOPE_CHOICES)
    permissions = models.ManyToManyField('Permission', through='RolePermission', related_name='roles')

    def __str__(self):
        return self.name


class Permission(models.Model):
    code = models.CharField(max_length=64, unique=True)     # masalan: file.delete
    description = models.CharField(max_length=255)

    def __str__(self):
        return self.code


class RolePermission(models.Model):
    role = models.ForeignKey(Role, on_delete=models.CASCADE)
    permission = models.ForeignKey(Permission, on_delete=models.CASCADE)

    class Meta:
        unique_together = ('role', 'permission')


class UserRole(models.Model):
    """Foydalanuvchining tizim darajasidagi roli (user / admin)."""
    user = models.ForeignKey(User, on_delete=models.CASCADE, related_name='system_roles')
    role = models.ForeignKey(Role, on_delete=models.PROTECT, limit_choices_to={'scope': Role.SCOPE_SYSTEM})
    granted_by = models.ForeignKey(User, null=True, blank=True, on_delete=models.SET_NULL, related_name='+')
    granted_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        unique_together = ('user', 'role')


# ---------------------------------------------------------------------------
# Sessiyalar, tokenlar
# ---------------------------------------------------------------------------
class UserSession(models.Model):
    """B4: foydalanuvchining faol sessiyalari — "barcha qurilmalardan chiqish" va admin paneli uchun."""
    user = models.ForeignKey(User, on_delete=models.CASCADE, related_name='sessions')
    session_key = models.CharField(max_length=64, unique=True)
    ip = models.GenericIPAddressField(null=True, blank=True)
    user_agent = models.CharField(max_length=300, blank=True)
    auth_method = models.CharField(max_length=32)            # password / google (+2fa)
    created_at = models.DateTimeField(auto_now_add=True)
    last_seen = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ['-last_seen']


class PasswordResetToken(models.Model):
    """A10: bir martalik token. Bazada faqat uning SHA-256 xeshi saqlanadi."""
    user = models.ForeignKey(User, on_delete=models.CASCADE, related_name='reset_tokens')
    token_hash = models.CharField(max_length=64, unique=True)
    created_at = models.DateTimeField(auto_now_add=True)
    expires_at = models.DateTimeField()
    used_at = models.DateTimeField(null=True, blank=True)

    def is_valid(self):
        return self.used_at is None and self.expires_at > timezone.now()


class BackupCode(models.Model):
    """A9: 2FA zaxira kodlari. Har biri bir marta ishlatiladi, xeshlangan holda saqlanadi."""
    user = models.ForeignKey(User, on_delete=models.CASCADE, related_name='backup_codes')
    code_hash = models.CharField(max_length=128)
    used_at = models.DateTimeField(null=True, blank=True)
