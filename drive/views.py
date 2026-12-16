import mimetypes
import uuid

from django import forms
from django.conf import settings
from django.contrib import messages
from django.contrib.auth.decorators import login_not_required
from django.db import transaction
from django.db.models import Q
from django.http import FileResponse
from django.shortcuts import redirect, render
from django.utils import timezone
from django.views.decorators.http import require_GET, require_http_methods, require_POST

from accounts.models import Role, User
from accounts.security import active_sessions
from audit.models import AuditLog
from audit.utils import log_event

from . import sharing
from .models import File, FileAccess, ShareLink
from .permissions import (check_file_permission, deny, file_permission_required,
                          system_permission_required)

SHAREABLE_ROLES = ('editor', 'viewer')    # "owner" rolini ulashish orqali berib bo'lmaydi


class UploadForm(forms.Form):
    file = forms.FileField(label='Fayl')
    description = forms.CharField(label='Izoh', required=False, max_length=2000,
                                  widget=forms.Textarea(attrs={'rows': 2}))

    def clean_file(self):
        f = self.cleaned_data['file']
        if f.size > settings.MAX_UPLOAD_SIZE:
            raise forms.ValidationError(f'Fayl hajmi {settings.MAX_UPLOAD_SIZE // (1024 * 1024)} MB dan oshmasligi kerak.')
        return f


class FileEditForm(forms.ModelForm):
    """T4: faqat name va description. owner, size, storage_name kabi maydonlar formada yo'q —
    so'rovga qo'shilsa ham e'tiborsiz qoldiriladi."""
    replace = forms.FileField(label='Yangi versiya (ixtiyoriy)', required=False)

    class Meta:
        model = File
        fields = ['name', 'description']
        widgets = {'description': forms.Textarea(attrs={'rows': 3})}

    def clean_replace(self):
        f = self.cleaned_data.get('replace')
        if f and f.size > settings.MAX_UPLOAD_SIZE:
            raise forms.ValidationError('Fayl juda katta.')
        return f


class ShareForm(forms.Form):
    email = forms.EmailField(label='Foydalanuvchi emaili',
                             widget=forms.EmailInput(attrs={'placeholder': 'email@example.com'}))
    role = forms.ChoiceField(label='Rol', choices=[('editor', 'Muharrir'), ('viewer', 'Ko‘ruvchi')])


class LinkForm(forms.Form):
    hours = forms.IntegerField(label='Amal qilish muddati (soat)', min_value=1, max_value=24, initial=24)


def _store(uploaded):
    settings.FILE_STORAGE_DIR.mkdir(parents=True, exist_ok=True)
    name = uuid.uuid4().hex
    with open(settings.FILE_STORAGE_DIR / name, 'wb') as out:
        for chunk in uploaded.chunks():
            out.write(chunk)
    return name


def _safe_filename(name):
    return name.replace('/', '_').replace('\\', '_').replace('\x00', '')[:255] or 'fayl'


# ---------------------------------------------------------------------------
# Bosh sahifa
# ---------------------------------------------------------------------------
@require_GET
def dashboard(request):
    """Foydalanuvchining umumiy holati. Barcha sonlar faqat o'z yozuvlari bo'yicha (C3)."""
    user = request.user
    accesses = FileAccess.objects.filter(user=user).select_related('file', 'file__owner', 'role')
    now = timezone.now()
    hour = timezone.localtime(now).hour
    greeting = 'Xayrli tong' if 5 <= hour < 12 else 'Xayrli kun' if hour < 18 else 'Xayrli kech'
    return render(request, 'drive/dashboard.html', {
        'greeting': greeting,
        'stats': {
            'mine': accesses.filter(role__code='owner').count(),
            'shared': accesses.exclude(role__code='owner').count(),
            'links': ShareLink.objects.filter(file__owner=user, revoked_at__isnull=True,
                                              expires_at__gt=now).count(),
            'used': sum(File.objects.filter(owner=user).values_list('size', flat=True)),
        },
        'recent': accesses.order_by('-file__updated_at')[:6],
        'events': AuditLog.objects.filter(user=user)[:8],
        'session_count': active_sessions(user).count(),
    })


# ---------------------------------------------------------------------------
# Ro'yxat va yuklash
# ---------------------------------------------------------------------------
@require_GET
def file_list(request):
    # C3: faqat foydalanuvchiga ruxsat etilgan fayllar
    accesses = (FileAccess.objects.filter(user=request.user)
                .select_related('file', 'file__owner', 'role').order_by('-file__updated_at'))
    q = request.GET.get('q', '').strip()
    if q:
        accesses = accesses.filter(Q(file__name__icontains=q) | Q(file__description__icontains=q))
    mine = [a for a in accesses if a.role.code == 'owner']
    shared = [a for a in accesses if a.role.code != 'owner']
    return render(request, 'drive/file_list.html', {
        'mine': mine, 'shared': shared, 'q': q, 'form': UploadForm(),
        'can_upload': request.user.has_system_perm('file.create'),
    })


@require_POST
@system_permission_required('file.create')
def file_upload(request):
    form = UploadForm(request.POST, request.FILES)
    if not form.is_valid():
        for errors in form.errors.values():
            for e in errors:
                messages.error(request, e)
        return redirect('file_list')
    uploaded = form.cleaned_data['file']
    name = _safe_filename(uploaded.name)
    with transaction.atomic():
        f = File.objects.create(
            owner=request.user, name=name, description=form.cleaned_data['description'],
            size=uploaded.size, storage_name=_store(uploaded),
            content_type=mimetypes.guess_type(name)[0] or 'application/octet-stream',
            updated_by=request.user,
        )
        FileAccess.objects.create(file=f, user=request.user, role=Role.objects.get(code='owner'),
                                  granted_by=request.user)
    log_event(request, 'file_upload', 'success', target=f'file:{f.pk}', size=f.size)
    messages.success(request, f'“{name}” yuklandi.')
    return redirect('file_detail', file_id=f.pk)


# ---------------------------------------------------------------------------
# Fayl bilan amallar (har biri RBAC + obyekt darajasida tekshiriladi)
# ---------------------------------------------------------------------------
@require_GET
@file_permission_required('file.read')
def file_detail(request, file, access):
    user = request.user
    can = {p.split('.')[1]: bool(check_file_permission(user, file, p))
           for p in ('file.download', 'file.update', 'file.delete', 'file.share', 'file.share_link')}
    ctx = {'file': file, 'access': access, 'can': can}
    if can['share']:
        ctx['accesses'] = file.accesses.select_related('user', 'role').order_by('granted_at')
        ctx['share_form'] = ShareForm()
    if can['share_link']:
        ctx['links'] = [(link, sharing.make_token(link)) for link in file.share_links.all()[:20]]
        ctx['link_form'] = LinkForm()
        ctx['now'] = timezone.now()
    return render(request, 'drive/file_detail.html', ctx)


@require_GET
@file_permission_required('file.download')
def file_download(request, file, access):
    log_event(request, 'file_download', 'success', target=f'file:{file.pk}')
    return _send_file(file)


def _send_file(file):
    # application/octet-stream + attachment: brauzer faylni sahifa sifatida bajarmaydi (XSS'ga qarshi)
    response = FileResponse(open(file.path, 'rb'), as_attachment=True, filename=file.name,
                            content_type='application/octet-stream')
    response['X-Content-Type-Options'] = 'nosniff'
    response['Cache-Control'] = 'private, no-store'
    return response


@require_http_methods(['GET', 'POST'])
@file_permission_required('file.update')
def file_edit(request, file, access):
    form = FileEditForm(request.POST or None, request.FILES or None, instance=file)
    if request.method == 'POST' and form.is_valid():
        f = form.save(commit=False)
        f.name = _safe_filename(f.name)
        f.updated_by = request.user
        new = form.cleaned_data.get('replace')
        old_path = None
        if new:
            old_path = f.path
            f.storage_name = _store(new)
            f.size = new.size
        f.save()
        if old_path:
            old_path.unlink(missing_ok=True)
        ignored = sorted(set(request.POST) - set(form.fields) - {'csrfmiddlewaretoken'})
        log_event(request, 'file_update', 'success', target=f'file:{f.pk}',
                  new_version=bool(new), ignored_fields=','.join(ignored))
        messages.success(request, 'O‘zgarishlar saqlandi.')
        return redirect('file_detail', file_id=f.pk)
    return render(request, 'drive/file_edit.html', {'file': file, 'form': form})


@require_POST
@file_permission_required('file.delete')         # RBAC + ABAC (faqat egasi)
def file_delete(request, file, access):
    file_id, name, path = file.pk, file.name, file.path
    file.delete()
    path.unlink(missing_ok=True)
    log_event(request, 'file_delete', 'success', target=f'file:{file_id}', name=name)
    messages.success(request, f'“{name}” o‘chirildi.')
    return redirect('file_list')


# ---------------------------------------------------------------------------
# Ulashish: foydalanuvchiga rol berish/olish (faqat egasi — ABAC)
# ---------------------------------------------------------------------------
@require_POST
@file_permission_required('file.share')
def share_add(request, file, access):
    form = ShareForm(request.POST)
    if not form.is_valid():
        messages.error(request, 'Email yoki rol noto‘g‘ri.')
        return redirect('file_detail', file_id=file.pk)
    role_code = form.cleaned_data['role']
    if role_code not in SHAREABLE_ROLES:
        return deny(request, 403, f'file:{file.pk} share role={role_code}', 'role_not_shareable')
    target = User.objects.filter(email__iexact=form.cleaned_data['email'], is_active=True).first()
    if target is None or target.pk == request.user.pk:
        messages.error(request, 'Bunday faol foydalanuvchi topilmadi (yoki bu o‘zingiz).')
        return redirect('file_detail', file_id=file.pk)
    role = Role.objects.get(code=role_code)
    obj, created = FileAccess.objects.update_or_create(
        file=file, user=target, defaults={'role': role, 'granted_by': request.user})
    log_event(request, 'role_change', 'success', target=f'file:{file.pk}',
              subject=target.email, new_role=role_code, op='grant' if created else 'update')
    messages.success(request, f'{target.email} ga “{role.name}” roli berildi.')
    return redirect('file_detail', file_id=file.pk)


def _get_share(request, file, access_id):
    """C3: access_id aynan shu faylga tegishli va egasining o'z yozuvi emasligi tekshiriladi."""
    return FileAccess.objects.select_related('user', 'role').filter(
        pk=access_id, file=file).exclude(user=file.owner).first()


@require_POST
@file_permission_required('file.share')
def share_update(request, file, access, access_id):
    share = _get_share(request, file, access_id)
    role_code = request.POST.get('role')
    if share is None or role_code not in SHAREABLE_ROLES:
        return deny(request, 403, f'file:{file.pk} share:{access_id}', 'invalid_share_update')
    old = share.role.code
    share.role = Role.objects.get(code=role_code)
    share.granted_by = request.user
    share.save()
    log_event(request, 'role_change', 'success', target=f'file:{file.pk}',
              subject=share.user.email, old_role=old, new_role=role_code, op='update')
    messages.success(request, 'Rol yangilandi.')
    return redirect('file_detail', file_id=file.pk)


@require_POST
@file_permission_required('file.share')
def share_remove(request, file, access, access_id):
    share = _get_share(request, file, access_id)
    if share is None:
        return deny(request, 403, f'file:{file.pk} share:{access_id}', 'invalid_share_remove')
    email, old = share.user.email, share.role.code
    share.delete()
    log_event(request, 'role_change', 'success', target=f'file:{file.pk}',
              subject=email, old_role=old, op='revoke')
    messages.success(request, f'{email} uchun kirish olib tashlandi.')
    return redirect('file_detail', file_id=file.pk)


# ---------------------------------------------------------------------------
# Muddatli ulashish havolasi (variantning o'ziga xos vazifasi)
# ---------------------------------------------------------------------------
@require_POST
@file_permission_required('file.share_link')     # RBAC + ABAC (faqat egasi)
def link_create(request, file, access):
    form = LinkForm(request.POST)
    if not form.is_valid():
        messages.error(request, 'Muddat 1 dan 24 soatgacha bo‘lishi kerak.')
        return redirect('file_detail', file_id=file.pk)
    link, _token = sharing.create_link(file, request.user, form.cleaned_data['hours'])
    log_event(request, 'share_link_created', 'success', target=f'file:{file.pk}',
              link=str(link.pk), expires_at=link.expires_at.isoformat())
    messages.success(request, f'Havola yaratildi: {form.cleaned_data["hours"]} soat amal qiladi.')
    return redirect('file_detail', file_id=file.pk)


@require_POST
@file_permission_required('file.share_link')
def link_revoke(request, file, access, link_id):
    link = ShareLink.objects.filter(pk=link_id, file=file, revoked_at__isnull=True).first()  # C3
    if link is None:
        return deny(request, 404, f'file:{file.pk} link:{link_id}', 'link_not_found')
    link.revoked_at = timezone.now()
    link.save(update_fields=['revoked_at'])
    log_event(request, 'share_link_revoked', 'success', target=f'file:{file.pk}', link=str(link.pk))
    messages.success(request, 'Havola bekor qilindi.')
    return redirect('file_detail', file_id=file.pk)


def _resolve_link(request, token):
    try:
        return sharing.verify_token(token)
    except sharing.InvalidShareToken as exc:
        log_event(request, 'share_link_used', 'denied', reason=str(exc))
        return None


def _invalid_link(request):
    return render(request, 'error.html', {
        'code': 404, 'title': 'Havola yaroqsiz',
        'message': 'Ulashish havolasi yaroqsiz, bekor qilingan yoki muddati (24 soat) tugagan.',
    }, status=404)


@login_not_required
@require_GET
def shared_view(request, token):
    link = _resolve_link(request, token)
    if link is None:
        return _invalid_link(request)
    return render(request, 'drive/shared.html', {'link': link, 'file': link.file, 'token': token})


@login_not_required
@require_GET
def shared_download(request, token):
    link = _resolve_link(request, token)
    if link is None:
        return _invalid_link(request)
    ShareLink.objects.filter(pk=link.pk).update(use_count=link.use_count + 1, last_used_at=timezone.now())
    log_event(request, 'share_link_used', 'success', target=f'file:{link.file_id}', link=str(link.pk))
    return _send_file(link.file)
