"""C5: administrator paneli — rol berish/olish, bloklash, faol sessiyalar, audit jurnali.
Har bir view server tomonida tizim ruxsati bilan himoyalangan (system_permission_required)."""
from datetime import timedelta

from django.contrib import messages
from django.contrib.sessions.models import Session
from django.db.models import Count, Prefetch, Q, Sum
from django.shortcuts import redirect, render
from django.utils import timezone
from django.views.decorators.http import require_GET, require_POST

from accounts.models import Role, User, UserRole
from accounts.security import active_sessions, terminate_sessions
from audit.models import AuditLog, verify_chain
from audit.utils import log_event
from drive.models import File
from drive.permissions import deny, system_permission_required


def _back(request, target):
    """Amaldan keyin foydalanuvchi sahifasiga yoki ro'yxatga qaytish (faqat ichki nomlar)."""
    if request.POST.get('back') == 'detail':
        return redirect('panel_user_detail', user_id=target.pk)
    return redirect('panel_users')


@require_GET
@system_permission_required('admin.users.manage')
def users(request):
    q = request.GET.get('q', '').strip()
    qs = User.objects.prefetch_related(
        Prefetch('system_roles', queryset=UserRole.objects.select_related('role'))).order_by('email')
    if q:
        qs = qs.filter(Q(email__icontains=q) | Q(full_name__icontains=q))
    qs = qs.annotate(file_count=Count('owned_files', distinct=True))
    day_ago = timezone.now() - timedelta(hours=24)
    return render(request, 'panel/users.html', {
        'users': qs, 'q': q,
        'system_roles': Role.objects.filter(scope=Role.SCOPE_SYSTEM),
        'stats': {
            'users': User.objects.count(),
            'blocked': User.objects.filter(is_active=False).count(),
            'sessions': active_sessions().count(),
            'denied': AuditLog.objects.filter(result=AuditLog.RESULT_DENIED, timestamp__gte=day_ago).count(),
        },
    })


@require_GET
@system_permission_required('admin.users.manage')
def user_detail(request, user_id):
    target = User.objects.filter(pk=user_id).first()
    if target is None:
        return deny(request, 404, f'user:{user_id}', 'not_found')
    owned = File.objects.filter(owner=target).aggregate(n=Count('id'), size=Sum('size'))
    return render(request, 'panel/user_detail.html', {
        'target': target,
        'is_self': target.pk == request.user.pk,
        'roles': [(r, r.code in target.system_role_codes())
                  for r in Role.objects.filter(scope=Role.SCOPE_SYSTEM)],
        'sessions': active_sessions(target),
        'current_key': request.session.session_key,
        'owned': owned,
        'shared_count': target.file_accesses.exclude(role__code='owner').count(),
        'events': AuditLog.objects.filter(user=target)[:25],
    })


def _target_user(request, user_id, action):
    """O'z-o'ziga nisbatan amal taqiqlanadi (o'z rolini oshirish/olish, o'zini bloklash)."""
    target = User.objects.filter(pk=user_id).first()
    if target is None:
        return None, deny(request, 404, f'user:{user_id} {action}', 'not_found')
    if target.pk == request.user.pk:
        return None, deny(request, 403, f'user:{user_id} {action}', 'self_modification')
    return target, None


@require_POST
@system_permission_required('admin.roles.manage')
def role_grant(request, user_id):
    target, error = _target_user(request, user_id, 'role_grant')
    if error:
        return error
    role = Role.objects.filter(code=request.POST.get('role'), scope=Role.SCOPE_SYSTEM).first()
    if role is None:
        return deny(request, 403, f'user:{user_id} role_grant', 'invalid_role')
    _, created = UserRole.objects.get_or_create(user=target, role=role, defaults={'granted_by': request.user})
    if created:
        log_event(request, 'role_change', 'success', target=f'user:{target.pk}',
                  subject=target.email, new_role=role.code, op='grant')
        messages.success(request, f'{target.email} ga “{role.name}” roli berildi.')
    return _back(request, target)


@require_POST
@system_permission_required('admin.roles.manage')
def role_revoke(request, user_id):
    target, error = _target_user(request, user_id, 'role_revoke')
    if error:
        return error
    deleted, _ = UserRole.objects.filter(user=target, role__code=request.POST.get('role'),
                                         role__scope=Role.SCOPE_SYSTEM).delete()
    if deleted:
        log_event(request, 'role_change', 'success', target=f'user:{target.pk}',
                  subject=target.email, old_role=request.POST.get('role'), op='revoke')
        messages.success(request, f'{target.email} dan rol olindi.')
    return _back(request, target)


@require_POST
@system_permission_required('admin.users.manage')
def user_block(request, user_id):
    target, error = _target_user(request, user_id, 'block')
    if error:
        return error
    target.is_active = not target.is_active
    target.save(update_fields=['is_active'])
    count = 0 if target.is_active else terminate_sessions(target)
    log_event(request, 'user_unblocked' if target.is_active else 'user_blocked', 'success',
              target=f'user:{target.pk}', subject=target.email, sessions_terminated=count)
    messages.success(request, f'{target.email} {"blokdan chiqarildi" if target.is_active else "bloklandi"}.')
    return _back(request, target)


@require_POST
@system_permission_required('admin.users.manage')
def user_unlock(request, user_id):
    target = User.objects.filter(pk=user_id).first()
    if target is None:
        return deny(request, 404, f'user:{user_id} unlock', 'not_found')
    target.failed_login_count = 0
    target.locked_until = None
    target.save(update_fields=['failed_login_count', 'locked_until'])
    log_event(request, 'account_unlocked', 'success', target=f'user:{target.pk}', subject=target.email)
    messages.success(request, f'{target.email} vaqtinchalik blokdan chiqarildi.')
    return _back(request, target)


@require_GET
@system_permission_required('admin.sessions.manage')
def sessions(request):
    return render(request, 'panel/sessions.html', {
        'sessions': active_sessions(), 'current_key': request.session.session_key,
    })


@require_POST
@system_permission_required('admin.sessions.manage')
def session_terminate(request, session_id):
    record = active_sessions().filter(pk=session_id).first()
    if record is None:
        return deny(request, 404, f'session:{session_id}', 'not_found')
    Session.objects.filter(session_key=record.session_key).delete()
    log_event(request, 'session_terminated_by_admin', 'success',
              target=f'session:{session_id}', subject=record.user.email)
    user = record.user
    record.delete()
    messages.success(request, 'Sessiya yakunlandi.')
    return _back(request, user) if request.POST.get('back') == 'detail' else redirect('panel_sessions')


@require_GET
@system_permission_required('admin.audit.read')
def audit(request):
    qs = AuditLog.objects.select_related('user')
    action = request.GET.get('action', '').strip()
    result = request.GET.get('result', '').strip()
    who = request.GET.get('who', '').strip()
    if action:
        qs = qs.filter(action__icontains=action)
    if result:
        qs = qs.filter(result=result)
    if who:
        qs = qs.filter(Q(actor_email__icontains=who) | Q(ip__icontains=who))
    return render(request, 'panel/audit.html', {
        'logs': qs[:300], 'action': action, 'result': result, 'who': who,
        'results': AuditLog.RESULT_CHOICES,
        'chain': verify_chain(),
    })
