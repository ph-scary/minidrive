"""Avtorizatsiya: RBAC (rol → ruxsat, bazadan) + ABAC (atributlar) + obyekt darajasidagi tekshiruv.

Har bir himoyalangan endpoint shu yerdagi dekoratorlardan biri orqali o'tadi.
"Deny by default": ruxsat aniq berilmagan bo'lsa — rad etiladi.
"""
from functools import wraps

from django.shortcuts import render

from accounts.models import RolePermission
from audit.utils import log_event

from .models import File, FileAccess

# C4 — variantning ABAC qoidasi: "Faylni faqat egasi o'chiradi va ulashadi".
# Formal yozuv:
#   ruxsat(u, f, a) = a ∈ {file.delete, file.share, file.share_link}
#                     ⇒ RBAC(rol(u, f), a)  ∧  f.owner_id = u.id  ∧  u.is_active
# Ya'ni rol jadvalida noto'g'ri yozuv paydo bo'lsa ham (masalan, kimgadir "owner" roli
# berilsa), haqiqiy egalik atributi tekshirilgani uchun boshqa foydalanuvchi o'chira/ulasha olmaydi.
OWNER_ONLY_ACTIONS = frozenset({'file.delete', 'file.share', 'file.share_link'})


class Decision:
    def __init__(self, allowed, reason='', access=None):
        self.allowed, self.reason, self.access = allowed, reason, access

    def __bool__(self):
        return self.allowed


def role_allows(role, perm_code):
    return RolePermission.objects.filter(role=role, permission__code=perm_code).exists()


def check_file_permission(user, file, perm_code):
    if not (user and user.is_authenticated and user.is_active):
        return Decision(False, 'unauthenticated')

    # Obyekt darajasi (C3): foydalanuvchining aynan shu fayldagi roli
    access = FileAccess.objects.select_related('role').filter(file=file, user=user).first()
    if access is None:
        return Decision(False, 'no_access')

    # RBAC (C2): rol × amal matritsasi
    if not role_allows(access.role, perm_code):
        return Decision(False, f'rbac:{access.role.code}', access)

    # ABAC (C4): egalik atributi
    if perm_code in OWNER_ONLY_ACTIONS and file.owner_id != user.pk:
        return Decision(False, 'abac:not_owner', access)

    return Decision(True, 'ok', access)


def _deny(request, status, target, reason):
    log_event(request, 'permission_denied', 'denied', target=target, reason=reason)
    titles = {403: 'Ruxsat yo‘q', 404: 'Topilmadi'}
    messages = {403: 'Bu amalni bajarish uchun ruxsatingiz yo‘q.',
                404: 'So‘ralgan resurs topilmadi yoki unga kirish huquqingiz yo‘q.'}
    return render(request, 'error.html', {'code': status, 'title': titles[status],
                                          'message': messages[status]}, status=status)


def file_permission_required(perm_code):
    """View'ga `file` va `access` uzatadi.

    - Fayl yo'q yoki foydalanuvchida unga umuman kirish yo'q → 404 (mavjudligi oshkor qilinmaydi, T1).
    - Kirish bor, lekin bu amalga ruxsat yo'q → 403 (T3, T12).
    """
    def decorator(view):
        @wraps(view)
        def wrapper(request, file_id, *args, **kwargs):
            file = File.objects.filter(pk=file_id).select_related('owner').first()
            target = f'file:{file_id} {perm_code}'
            if file is None:
                return _deny(request, 404, target, 'not_found')
            decision = check_file_permission(request.user, file, perm_code)
            if not decision:
                status = 404 if decision.reason == 'no_access' else 403
                return _deny(request, status, target, decision.reason)
            return view(request, file, decision.access, *args, **kwargs)
        return wrapper
    return decorator


def system_permission_required(perm_code):
    """Tizim darajasidagi ruxsat (masalan, admin paneli). T2: oddiy foydalanuvchi → 403 + audit."""
    def decorator(view):
        @wraps(view)
        def wrapper(request, *args, **kwargs):
            if not (request.user.is_authenticated and request.user.has_system_perm(perm_code)):
                return _deny(request, 403, f'{request.path} {perm_code}', 'rbac:system')
            return view(request, *args, **kwargs)
        return wrapper
    return decorator


def deny(request, status, target, reason):
    return _deny(request, status, target, reason)
