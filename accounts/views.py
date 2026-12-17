from django.conf import settings
from django.contrib import messages
from django.contrib.auth.decorators import login_not_required
from django.core import signing
from django.db import transaction
from django.shortcuts import redirect, render
from django.utils import timezone
from django.views.decorators.http import require_http_methods, require_POST

from audit.models import AuditLog
from audit.utils import log_event

from . import emails, google, otp
from .forms import (ChangePasswordForm, EmailForm, LoginForm, OTPForm, ProfileForm, RegisterForm,
                    SetPasswordForm)
from .models import Role, User, UserRole
from .security import (active_sessions, check_password_constant_time, complete_login, get_pending_2fa,
                       format_wait, ip_is_blocked, lock_remaining, logout_current, register_failure, safe_next,
                       start_pending_2fa, terminate_sessions)

GENERIC_LOGIN_ERROR = 'Email yoki parol noto‘g‘ri.'


def locked_error(seconds=None):
    """Bloklash xabari: qolgan vaqt ma'lum bo'lsa — aniq vaqt (A8, bosqichli bloklash)."""
    wait = f'{format_wait(seconds)}dan keyin' if seconds else 'birozdan keyin'
    return f'Juda ko‘p muvaffaqiyatsiz urinish. {wait} qayta urinib ko‘ring.'


def _finish_first_factor(request, user, method, next_url):
    """Birinchi omil (parol yoki Google) o'tgach: 2FA yoqilgan bo'lsa — TOTP sahifasi."""
    if user.totp_enabled:
        start_pending_2fa(request, user, method, next_url)
        return redirect('login_2fa')
    complete_login(request, user, method)
    return redirect(safe_next(request, next_url))


# ---------------------------------------------------------------------------
# Maxfiylik siyosati (ochiq sahifa: Google OAuth "Branding" talabi)
# ---------------------------------------------------------------------------
@login_not_required
@require_http_methods(['GET'])
def privacy(request):
    return render(request, 'privacy.html', {
        'max_upload_mb': settings.MAX_UPLOAD_SIZE // (1024 * 1024),
        'share_hours': int(settings.SHARE_LINK_MAX_AGE.total_seconds() // 3600),
        'idle_minutes': settings.SESSION_IDLE_TIMEOUT // 60,
        'absolute_hours': settings.SESSION_ABSOLUTE_TIMEOUT // 3600,
    })


# ---------------------------------------------------------------------------
# A1, A3: ro'yxatdan o'tish
# ---------------------------------------------------------------------------
@login_not_required
@require_http_methods(['GET', 'POST'])
def register_view(request):
    if request.user.is_authenticated:
        return redirect('dashboard')
    form = RegisterForm(request.POST or None)
    if request.method == 'POST' and form.is_valid():
        email = form.cleaned_data['email'].lower()
        if User.objects.filter(email__iexact=email).exists():
            # Email mavjudligi oshkor qilinmaydi: javob bir xil, egasiga ogohlantirish xati
            emails.send_already_registered(email)
            log_event(request, 'register', 'failure', email=email, reason='email_exists')
        else:
            with transaction.atomic():
                user = User.objects.create_user(email, form.cleaned_data['password1'],
                                                full_name=form.cleaned_data['full_name'])
                UserRole.objects.create(user=user, role=Role.objects.get(code='user'))
            emails.send_verification(user, force=True)
            log_event(request, 'register', 'success', user=user, method='password')
        messages.success(request, 'Ro‘yxatdan o‘tish so‘rovi qabul qilindi. Emailingizga tasdiqlash havolasi '
                                  'yuborildi — havolani bosganingizdan keyin kira olasiz. Xat ko‘rinmasa, '
                                  '“Spam” papkasini tekshiring.')
        return redirect('login')
    return render(request, 'accounts/register.html', {'form': form})


@login_not_required
def verify_email(request, token):
    try:
        uid, email = emails.read_verification(token)
    except signing.BadSignature:
        log_event(request, 'email_verify', 'failure', reason='bad_or_expired_token')
        messages.error(request, 'Tasdiqlash havolasi yaroqsiz yoki muddati o‘tgan. Email va parol bilan '
                                'kirishga urinib ko‘ring — yangi havola yuboriladi.')
        return redirect('login')
    user = User.objects.filter(pk=uid, email=email).first()
    if user and not user.email_verified:
        user.email_verified = True
        user.save(update_fields=['email_verified'])
        log_event(request, 'email_verify', 'success', user=user)
    messages.success(request, 'Email tasdiqlandi.' if request.user.is_authenticated
                     else 'Email tasdiqlandi. Endi kirishingiz mumkin.')
    return redirect('profile' if request.user.is_authenticated else 'login')


@require_POST
def resend_verification(request):
    if not request.user.email_verified:
        if emails.send_verification(request.user):
            messages.info(request, 'Tasdiqlash xati qayta yuborildi.')
        else:
            messages.error(request, 'Xat yuborilmadi: biroz kutib qayta urinib ko‘ring.')
    return redirect('profile')


# ---------------------------------------------------------------------------
# A1, A8: parol bilan kirish
# ---------------------------------------------------------------------------
@login_not_required
@require_http_methods(['GET', 'POST'])
def login_view(request):
    if request.user.is_authenticated:
        return redirect('dashboard')
    next_url = request.POST.get('next') or request.GET.get('next', '')
    form = LoginForm(request.POST or None)

    if request.method == 'POST' and form.is_valid():
        email = form.cleaned_data['email'].lower()
        password = form.cleaned_data['password']
        user = User.objects.filter(email__iexact=email).first()

        if ip_is_blocked(request):
            log_event(request, 'login_blocked', 'denied', user=user, email=email, reason='ip_blocked')
            form.add_error(None, locked_error())
        elif remaining := lock_remaining(email, user):
            log_event(request, 'login_blocked', 'denied', user=user, email=email,
                      seconds_left=remaining)
            form.add_error(None, locked_error(remaining))
        elif not check_password_constant_time(user, password):
            register_failure(request, email, user, reason='bad_password')
            remaining = lock_remaining(email, user)
            form.add_error(None, locked_error(remaining) if remaining else GENERIC_LOGIN_ERROR)
        elif not user.is_active:
            log_event(request, 'login_blocked', 'denied', user=user, reason='account_disabled')
            form.add_error(None, 'Akkaunt administrator tomonidan bloklangan.')
        elif not user.email_verified:
            # Parol to'g'ri, lekin email egaligi hali isbotlanmagan: kirish yo'q, havola qayta yuboriladi
            sent = emails.send_verification(user)
            log_event(request, 'login_blocked', 'denied', user=user, reason='email_unverified', mail_sent=sent)
            form.add_error(None, 'Email manzilingiz hali tasdiqlanmagan. Pochtangizdagi havolani bosing'
                                 + (' — yangi havola hozir yuborildi.' if sent else '.')
                                 + ' Xat ko‘rinmasa, “Spam” papkasini tekshiring.')
        else:
            return _finish_first_factor(request, user, 'password', next_url)

    return render(request, 'accounts/login.html', {
        'form': form, 'next': next_url, 'google_enabled': google.is_configured(),
    })


@login_not_required
@require_http_methods(['GET', 'POST'])
def login_2fa(request):
    user, pending = get_pending_2fa(request)
    if user is None:
        messages.error(request, 'Kirish sessiyasi muddati tugadi. Qaytadan kiring.')
        return redirect('login')

    form = OTPForm(request.POST or None)
    if request.method == 'POST' and form.is_valid():
        code = form.cleaned_data['code']
        if user.is_locked():
            request.session.pop('pending_2fa', None)
            log_event(request, 'login_blocked', 'denied', user=user, stage='2fa')
            messages.error(request, locked_error(lock_remaining(user.email, user)))
            return redirect('login')
        if otp.verify_totp(user, code):
            complete_login(request, user, pending['method'] + '+totp')
            return redirect(safe_next(request, pending['next']))
        if otp.use_backup_code(user, code):
            log_event(request, '2fa_backup_code_used', 'success', user=user,
                      remaining=user.backup_codes.filter(used_at__isnull=True).count())
            complete_login(request, user, pending['method'] + '+backup')
            return redirect(safe_next(request, pending['next']))
        register_failure(request, user.email, user, reason='bad_2fa_code')
        if user.is_locked():
            request.session.pop('pending_2fa', None)
            messages.error(request, locked_error(lock_remaining(user.email, user)))
            return redirect('login')
        form.add_error('code', 'Kod noto‘g‘ri.')
    return render(request, 'accounts/login_2fa.html', {'form': form})


# ---------------------------------------------------------------------------
# B4: chiqish
# ---------------------------------------------------------------------------
@require_POST
def logout_view(request):
    logout_current(request, reason='logout')
    messages.info(request, 'Tizimdan chiqdingiz.')
    return redirect('login')


@require_POST
def logout_all(request):
    user = request.user
    count = terminate_sessions(user)            # joriy sessiya ham kiradi
    logout_current(request, reason='logout_all')
    log_event(request, 'logout_all_devices', 'success', user=user, sessions=count)
    messages.info(request, f'Barcha qurilmalardan chiqildi ({count} ta sessiya).')
    return redirect('login')


@require_POST
def session_revoke(request, session_id):
    # C3: faqat o'z sessiyasi — boshqa foydalanuvchining sessiya id'si 404 beradi
    record = active_sessions(request.user).filter(pk=session_id).first()
    if record is None:
        log_event(request, 'permission_denied', 'denied', target=f'session:{session_id}', reason='not_owner')
        return render(request, 'error.html', {'code': 404, 'title': 'Topilmadi'}, status=404)
    if record.session_key == request.session.session_key:
        return logout_view(request)
    from django.contrib.sessions.models import Session
    Session.objects.filter(session_key=record.session_key).delete()
    record.delete()
    log_event(request, 'session_revoked', 'success', target=f'session:{session_id}')
    messages.success(request, 'Sessiya yakunlandi.')
    return redirect('profile')


# ---------------------------------------------------------------------------
# A10: parolni tiklash
# ---------------------------------------------------------------------------
@login_not_required
@require_http_methods(['GET', 'POST'])
def password_reset(request):
    form = EmailForm(request.POST or None)
    if request.method == 'POST' and form.is_valid():
        email = form.cleaned_data['email'].lower()
        user = User.objects.filter(email__iexact=email, is_active=True).first()
        if user is not None:
            emails.send_reset(user, emails.create_reset_token(user))
        else:
            emails.send_no_account(email)
        log_event(request, 'password_reset_requested', 'success', user=user, email=email,
                  account_exists=user is not None)
        # Javob email mavjudligidan qat'i nazar bir xil
        messages.info(request, 'Agar bu email ro‘yxatdan o‘tgan bo‘lsa, tiklash havolasi yuborildi '
                               '(15 daqiqa amal qiladi).')
        return redirect('login')
    return render(request, 'accounts/password_reset.html', {'form': form})


@login_not_required
@require_http_methods(['GET', 'POST'])
def password_reset_confirm(request, token):
    reset = emails.find_reset_token(token)
    if reset is None:
        log_event(request, 'password_reset', 'failure', reason='invalid_or_expired_token')
        messages.error(request, 'Havola yaroqsiz, ishlatilgan yoki muddati o‘tgan.')
        return redirect('password_reset')
    user = reset.user
    form = SetPasswordForm(user, request.POST or None)
    if request.method == 'POST' and form.is_valid():
        with transaction.atomic():
            user.set_password(form.cleaned_data['password1'])
            user.failed_login_count = 0
            user.locked_until = None
            user.email_verified = True       # havola emailga kelgan — egalik isbotlandi
            user.save()
            reset.used_at = timezone.now()
            reset.save(update_fields=['used_at'])
        count = terminate_sessions(user)
        log_event(request, 'password_reset', 'success', user=user, sessions_terminated=count)
        messages.success(request, 'Parol yangilandi. Barcha sessiyalar yakunlandi — yangi parol bilan kiring.')
        return redirect('login')
    return render(request, 'accounts/password_reset_confirm.html', {'form': form})


# ---------------------------------------------------------------------------
# Profil va xavfsizlik sozlamalari
# ---------------------------------------------------------------------------
@require_http_methods(['GET', 'POST'])
def profile(request):
    form = ProfileForm(request.POST or None, instance=request.user)
    if request.method == 'POST' and form.is_valid():
        form.save()
        ignored = sorted(set(request.POST) - set(form.fields) - {'csrfmiddlewaretoken'})
        log_event(request, 'profile_update', 'success', ignored_fields=','.join(ignored))
        messages.success(request, 'Profil saqlandi.')
        return redirect('profile')
    return render(request, 'accounts/profile.html', {
        'form': form,
        'sessions': active_sessions(request.user),
        'current_key': request.session.session_key,
        'backup_left': request.user.backup_codes.filter(used_at__isnull=True).count(),
        'google_enabled': google.is_configured(),
        'roles': request.user.system_roles.select_related('role'),
        'events': AuditLog.objects.filter(user=request.user)[:15],   # C3: faqat o'z yozuvlari
    })


@require_http_methods(['GET', 'POST'])
def change_password(request):
    user = request.user
    if not user.has_usable_password():
        messages.info(request, 'Akkauntingiz Google orqali yaratilgan. Parol o‘rnatish uchun “Parolni tiklash” dan foydalaning.')
        return redirect('profile')
    form = ChangePasswordForm(user, request.POST or None)
    if request.method == 'POST' and form.is_valid():
        user.set_password(form.cleaned_data['password1'])
        user.save()
        terminate_sessions(user)
        log_event(request, 'password_change', 'success', user=user)
        # Parol o'zgargach barcha sessiyalar yopiladi, joriy qurilmada yangi sessiya ochiladi
        complete_login(request, user, request.session.get('auth_method', 'password'))
        messages.success(request, 'Parol o‘zgartirildi. Boshqa qurilmalardagi sessiyalar yakunlandi.')
        return redirect('profile')
    return render(request, 'accounts/change_password.html', {'form': form})


# ---------------------------------------------------------------------------
# A9: TOTP 2FA sozlash
# ---------------------------------------------------------------------------
@require_http_methods(['GET', 'POST'])
def totp_setup(request):
    user = request.user
    if user.totp_enabled:
        return redirect('profile')
    secret = request.session.get('totp_setup_secret')
    if not secret:
        secret = otp.new_secret()
        request.session['totp_setup_secret'] = secret

    form = OTPForm(request.POST or None)
    if request.method == 'POST' and form.is_valid():
        if otp.verify_totp(user, form.cleaned_data['code'], secret=secret):
            user.totp_secret = secret
            user.totp_enabled = True
            user.save(update_fields=['totp_secret', 'totp_enabled', 'totp_last_step'])
            del request.session['totp_setup_secret']
            codes = otp.generate_backup_codes(user)
            log_event(request, '2fa_enabled', 'success')
            return render(request, 'accounts/backup_codes.html', {'codes': codes})
        form.add_error('code', 'Kod noto‘g‘ri. Telefoningizdagi vaqt to‘g‘riligini tekshiring.')

    uri = otp.provisioning_uri(user, secret)
    return render(request, 'accounts/totp_setup.html', {
        'form': form, 'secret': secret, 'qr_svg': otp.qr_svg(uri),
    })


@require_POST
def totp_disable(request):
    user = request.user
    form = OTPForm(request.POST)
    if form.is_valid() and (otp.verify_totp(user, form.cleaned_data['code'])
                            or otp.use_backup_code(user, form.cleaned_data['code'])):
        user.totp_enabled = False
        user.totp_secret = ''
        user.save(update_fields=['totp_enabled', 'totp_secret'])
        user.backup_codes.all().delete()
        log_event(request, '2fa_disabled', 'success')
        messages.success(request, 'Ikki faktorli autentifikatsiya o‘chirildi.')
    else:
        log_event(request, '2fa_disabled', 'failure', reason='bad_code')
        messages.error(request, '2FA ni o‘chirish uchun to‘g‘ri kod kiriting.')
    return redirect('profile')


@require_POST
def backup_codes_regenerate(request):
    user = request.user
    form = OTPForm(request.POST)
    if not (user.totp_enabled and form.is_valid() and otp.verify_totp(user, form.cleaned_data['code'])):
        messages.error(request, 'Yangi zaxira kodlar uchun authenticator kodini kiriting.')
        return redirect('profile')
    codes = otp.generate_backup_codes(user)
    log_event(request, '2fa_backup_codes_regenerated', 'success')
    return render(request, 'accounts/backup_codes.html', {'codes': codes})


# ---------------------------------------------------------------------------
# A4–A7: Google orqali kirish
# ---------------------------------------------------------------------------
@login_not_required
def google_login(request):
    if not google.is_configured():
        messages.error(request, 'Google orqali kirish sozlanmagan (.env da GOOGLE_CLIENT_ID/SECRET).')
        return redirect('login')
    mode = 'link' if request.user.is_authenticated and request.GET.get('link') == '1' else 'login'
    if mode == 'login' and request.user.is_authenticated:
        return redirect('dashboard')
    return redirect(google.build_authorization_url(request, mode, request.GET.get('next', '')))


@login_not_required
def google_callback(request):
    try:
        flow = google.pop_flow(request)
        google.validate_state(flow, request.GET.get('state'))        # A6 / T8
        if request.GET.get('error'):
            raise google.OAuthError(f'Google xatosi: {request.GET["error"][:50]}')
        code = request.GET.get('code')
        if not code:
            raise google.OAuthError('code yo‘q')
        tokens = google.exchange_code(code, flow['code_verifier'])    # PKCE
        claims = google.verify_id_token(tokens['id_token'], flow['nonce'])  # A5 / T9
    except google.OAuthError as exc:
        log_event(request, 'google_login', 'denied', reason=str(exc))
        messages.error(request, 'Google orqali kirish rad etildi.')
        return redirect('profile' if request.user.is_authenticated else 'login')

    sub, email = claims['sub'], claims['email'].lower()

    if flow['mode'] == 'link':
        return _google_link(request, flow, sub, email)
    return _google_login(request, flow, claims, sub, email)


def _google_link(request, flow, sub, email):
    """Profildan bog'lash: foydalanuvchi allaqachon o'z paroli bilan kirgan."""
    user = request.user
    if not user.is_authenticated or user.pk != flow['link_user_id']:
        log_event(request, 'google_link', 'denied', reason='session_mismatch')
        messages.error(request, 'Bog‘lash rad etildi.')
        return redirect('login')
    other = User.objects.filter(google_sub=sub).exclude(pk=user.pk).first()
    if other is not None:
        log_event(request, 'google_link', 'denied', reason='sub_already_linked')
        messages.error(request, 'Bu Google akkaunt boshqa foydalanuvchiga bog‘langan.')
        return redirect('profile')
    user.google_sub = sub
    user.save(update_fields=['google_sub'])
    log_event(request, 'google_link', 'success', google_email=email)
    messages.success(request, f'Google akkaunt ({email}) bog‘landi.')
    return redirect('profile')


def _google_login(request, flow, claims, sub, email):
    user = User.objects.filter(google_sub=sub).first()

    if user is None:
        existing = User.objects.filter(email__iexact=email).first()
        if existing is not None:
            # A7: bir xil email — faqat ikkala tomonda ham email tasdiqlangan bo'lsa bog'lanadi.
            # Google tomoni verify_id_token() da (email_verified=true) tekshirilgan.
            if not existing.email_verified:
                log_event(request, 'google_link', 'denied', user=existing, reason='local_email_unverified')
                messages.error(request, 'Bu email bilan parolli akkaunt mavjud, lekin email hali tasdiqlanmagan. '
                                        'Avval parol bilan kirib emailni tasdiqlang yoki profildan Google’ni bog‘lang.')
                return redirect('login')
            existing.google_sub = sub
            existing.save(update_fields=['google_sub'])
            log_event(request, 'google_link', 'success', user=existing, method='auto_verified_email')
            user = existing
        else:
            with transaction.atomic():
                user = User.objects.create_user(email, None, full_name=claims.get('name', '')[:150],
                                                email_verified=True, google_sub=sub)
                UserRole.objects.create(user=user, role=Role.objects.get(code='user'))
            log_event(request, 'register', 'success', user=user, method='google')

    if not user.is_active:
        log_event(request, 'login_blocked', 'denied', user=user, reason='account_disabled')
        messages.error(request, 'Akkaunt administrator tomonidan bloklangan.')
        return redirect('login')
    if user.is_locked():
        log_event(request, 'login_blocked', 'denied', user=user, method='google')
        messages.error(request, locked_error(lock_remaining(user.email, user)))
        return redirect('login')
    return _finish_first_factor(request, user, 'google', flow.get('next', ''))


@require_POST
def google_unlink(request):
    user = request.user
    if not user.has_usable_password():
        messages.error(request, 'Avval parol o‘rnating, aks holda akkauntga kira olmay qolasiz.')
        return redirect('profile')
    user.google_sub = None
    user.save(update_fields=['google_sub'])
    log_event(request, 'google_unlink', 'success')
    messages.success(request, 'Google akkaunt uzildi.')
    return redirect('profile')
