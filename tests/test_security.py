"""Xavfsizlik testlari: T1–T12 (topshiriqning 4-bo'limi) va asosiy talablar (A, B, C, D).

Ishga tushirish:  python manage.py test tests -v 2
"""
import re
import time
from datetime import timedelta
from unittest import mock
from urllib.parse import urlparse

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from django.conf import settings
from django.core import mail
from django.core.cache import cache
from django.test import Client, TestCase, override_settings
from django.urls import reverse
from django.utils import timezone

from accounts import google
from accounts.models import Role, User, UserRole, UserSession
from audit.models import AuditLog
from drive import sharing
from drive.models import File, FileAccess, ShareLink

PASSWORD = 'Kuchli-Parol-2026!'
CLIENT_ID = 'test-client-id.apps.googleusercontent.com'


def make_user(email, admin=False, verified=True, **extra):
    user = User.objects.create_user(email, PASSWORD, email_verified=verified, **extra)
    UserRole.objects.create(user=user, role=Role.objects.get(code='user'))
    if admin:
        UserRole.objects.create(user=user, role=Role.objects.get(code='admin'))
    return user


def make_file(owner, name='hisobot.pdf'):
    settings.FILE_STORAGE_DIR.mkdir(parents=True, exist_ok=True)
    storage = f'test-{owner.pk}-{name}-{time.time_ns()}'
    (settings.FILE_STORAGE_DIR / storage).write_bytes(b'maxfiy ma\'lumot')
    f = File.objects.create(owner=owner, name=name, size=15, storage_name=storage)
    FileAccess.objects.create(file=f, user=owner, role=Role.objects.get(code='owner'))
    return f


def share(file, user, role):
    return FileAccess.objects.create(file=file, user=user, role=Role.objects.get(code=role))


def login(client, email, password=PASSWORD, **extra):
    return client.post(reverse('login'), {'email': email, 'password': password, **extra})


def denied(action='permission_denied'):
    return AuditLog.objects.filter(action=action, result='denied')


class Base(TestCase):
    def setUp(self):
        self.alice = make_user('alice@example.com', full_name='Alice')     # fayl egasi
        self.bob = make_user('bob@example.com', full_name='Bob')           # boshqa foydalanuvchi
        self.admin = make_user('admin@example.com', admin=True)
        self.file = make_file(self.alice)
        self.c_alice, self.c_bob, self.c_admin = Client(), Client(), Client()
        login(self.c_alice, 'alice@example.com')
        login(self.c_bob, 'bob@example.com')
        login(self.c_admin, 'admin@example.com')

    def tearDown(self):
        for f in File.objects.all():
            f.path.unlink(missing_ok=True)


# ===========================================================================
# T1–T12
# ===========================================================================
class T01_IDOR(Base):
    def test_other_users_file_by_id_returns_404(self):
        for name in ('file_detail', 'file_download', 'file_edit'):
            r = self.c_bob.get(reverse(name, args=[self.file.pk]))
            self.assertEqual(r.status_code, 404, name)
        self.assertTrue(denied().filter(user=self.bob, details__reason='no_access').exists())

    def test_other_users_session_id_returns_404(self):
        alice_session = UserSession.objects.filter(user=self.alice).first()
        r = self.c_bob.post(reverse('session_revoke', args=[alice_session.pk]))
        self.assertEqual(r.status_code, 404)
        self.assertTrue(UserSession.objects.filter(pk=alice_session.pk).exists())


class T02_VerticalEscalation(Base):
    def test_regular_user_cannot_access_admin_endpoints(self):
        for url in (reverse('panel_users'), reverse('panel_sessions'), reverse('panel_audit')):
            self.assertEqual(self.c_bob.get(url).status_code, 403, url)
        r = self.c_bob.post(reverse('panel_role_grant', args=[self.bob.pk]), {'role': 'admin'})
        self.assertEqual(r.status_code, 403)
        self.assertFalse(self.bob.is_admin)
        self.assertTrue(denied().filter(user=self.bob, details__reason='rbac:system').exists())


class T03_HorizontalEscalation(Base):
    def test_same_role_user_cannot_modify_others_file(self):
        bob_file = make_file(self.bob, 'bob.txt')
        r = self.c_alice.post(reverse('file_edit', args=[bob_file.pk]), {'name': 'hacked', 'description': ''})
        self.assertEqual(r.status_code, 404)
        r = self.c_bob.post(reverse('file_delete', args=[self.file.pk]))
        self.assertEqual(r.status_code, 404)
        self.assertTrue(File.objects.filter(pk=self.file.pk).exists())

    def test_viewer_cannot_edit(self):
        share(self.file, self.bob, 'viewer')
        r = self.c_bob.post(reverse('file_edit', args=[self.file.pk]), {'name': 'hacked', 'description': ''})
        self.assertEqual(r.status_code, 403)
        self.file.refresh_from_db()
        self.assertEqual(self.file.name, 'hisobot.pdf')


class T04_MassAssignment(Base):
    def test_profile_update_ignores_role_and_flags(self):
        r = self.c_bob.post(reverse('profile'), {
            'full_name': 'Bob B', 'role': 'admin', 'is_active': 'on', 'email': 'evil@example.com',
            'email_verified': 'on', 'totp_enabled': 'on'})
        self.assertEqual(r.status_code, 302)
        self.bob.refresh_from_db()
        self.assertEqual(self.bob.full_name, 'Bob B')
        self.assertEqual(self.bob.email, 'bob@example.com')
        self.assertFalse(self.bob.is_admin)
        self.assertFalse(self.bob.totp_enabled)

    def test_file_edit_ignores_owner_field(self):
        share(self.file, self.bob, 'editor')
        self.c_bob.post(reverse('file_edit', args=[self.file.pk]),
                        {'name': 'yangi.pdf', 'description': '', 'owner': self.bob.pk})
        self.file.refresh_from_db()
        self.assertEqual(self.file.name, 'yangi.pdf')
        self.assertEqual(self.file.owner, self.alice)

    def test_share_cannot_grant_owner_role(self):
        r = self.c_alice.post(reverse('share_add', args=[self.file.pk]),
                              {'email': 'bob@example.com', 'role': 'owner'})
        self.assertEqual(r.status_code, 302)
        self.assertFalse(FileAccess.objects.filter(file=self.file, user=self.bob).exists())


class T05_BruteForce(TestCase):
    """A8: 5-xato urinishdan boshlab bosqichma-bosqich oshib boruvchi bloklash."""

    def setUp(self):
        cache.clear()           # IP hisoblagichi boshqa testlardan qolmasin
        self.addCleanup(cache.clear)

    def test_lockout_after_five_failures(self):
        user = make_user('victim@example.com')
        c = Client()
        for _ in range(10):
            r = login(c, 'victim@example.com', 'notogri-parol-123')
        user.refresh_from_db()
        self.assertTrue(user.is_locked())
        # To'g'ri parol bilan ham bloklash davomida kirib bo'lmaydi
        r = login(c, 'victim@example.com')
        self.assertEqual(r.status_code, 200)
        self.assertContains(r, 'Juda ko‘p muvaffaqiyatsiz urinish')
        self.assertNotIn('_auth_user_id', c.session)
        self.assertTrue(AuditLog.objects.filter(action='account_locked', user=user).exists())
        self.assertTrue(denied('login_blocked').filter(user=user).exists())

    def test_four_failures_do_not_lock(self):
        user = make_user('dave@example.com')
        c = Client()
        for _ in range(4):
            r = login(c, 'dave@example.com', 'notogri-parol-123')
        self.assertContains(r, 'Email yoki parol noto‘g‘ri')
        user.refresh_from_db()
        self.assertFalse(user.is_locked())
        self.assertEqual(user.failed_login_count, 4)

    def test_lockout_grows_30s_1m_5m_15m(self):
        user = make_user('erin@example.com')
        c = Client()
        for _ in range(4):
            login(c, 'erin@example.com', 'notogri-parol-123')
        expected = [30, 60, 5 * 60, 15 * 60, 15 * 60]      # 5-, 6-, 7-, 8-, 9-xato
        for seconds in expected:
            before = timezone.now()
            r = login(c, 'erin@example.com', 'notogri-parol-123')
            self.assertContains(r, 'Juda ko‘p muvaffaqiyatsiz urinish')
            user.refresh_from_db()
            lock = (user.locked_until - before).total_seconds()
            self.assertAlmostEqual(lock, seconds, delta=2)
            # bloklash muddati o'tdi — hisoblagich nolga tushmaydi, keyingi xato uzunroq bloklaydi
            user.locked_until = timezone.now() - timedelta(seconds=1)
            user.save(update_fields=['locked_until'])
        self.assertEqual(user.failed_login_count, 9)
        log = AuditLog.objects.filter(action='account_locked', user=user).order_by('id')
        self.assertEqual([e.details['seconds'] for e in log], expected)

    def test_message_shows_remaining_time(self):
        make_user('frank@example.com')
        c = Client()
        for _ in range(5):
            r = login(c, 'frank@example.com', 'notogri-parol-123')
        self.assertContains(r, 'soniyadan keyin qayta urinib ko‘ring')

    def test_successful_login_resets_counter(self):
        user = make_user('gina@example.com')
        c = Client()
        for _ in range(5):
            login(c, 'gina@example.com', 'notogri-parol-123')
        user.refresh_from_db()
        user.locked_until = timezone.now() - timedelta(seconds=1)
        user.save(update_fields=['locked_until'])
        login(c, 'gina@example.com')
        self.assertIn('_auth_user_id', c.session)
        user.refresh_from_db()
        self.assertEqual(user.failed_login_count, 0)
        self.assertIsNone(user.locked_until)

    def test_nonexistent_email_gets_same_lockout_message(self):
        c = Client()
        for _ in range(4):
            r = login(c, 'nobody@example.com', 'notogri-parol-123')
        self.assertContains(r, 'Email yoki parol noto‘g‘ri')
        r = login(c, 'nobody@example.com', 'notogri-parol-123')
        self.assertContains(r, '30 soniyadan keyin')     # mavjud hisob bilan bir xil sxema

    def test_ip_blocked_after_many_failures(self):
        c = Client()
        for i in range(settings.IP_MAX_FAILURES):
            login(c, f'user{i}@example.com', 'notogri-parol-123')   # har xil email — hisob bloklanmaydi
        make_user('henry@example.com')
        r = login(c, 'henry@example.com')
        self.assertContains(r, 'Juda ko‘p muvaffaqiyatsiz urinish')
        self.assertNotIn('_auth_user_id', c.session)


class T06_SessionFixation(TestCase):
    def test_session_id_changes_after_login(self):
        make_user('carol@example.com')
        c = Client()
        s = c.session
        s['pre_login'] = True
        s.save()
        c.cookies[settings.SESSION_COOKIE_NAME] = s.session_key
        before = s.session_key
        login(c, 'carol@example.com')
        after = c.cookies[settings.SESSION_COOKIE_NAME].value
        self.assertNotEqual(before, after)
        self.assertIn('_auth_user_id', c.session)


class T07_SessionAfterLogout(Base):
    def test_old_cookie_rejected_after_logout(self):
        old = self.c_bob.cookies[settings.SESSION_COOKIE_NAME].value
        self.c_bob.post(reverse('logout'))
        attacker = Client()
        attacker.cookies[settings.SESSION_COOKIE_NAME] = old
        r = attacker.get(reverse('file_list'))
        self.assertEqual(r.status_code, 302)
        self.assertTrue(r.url.startswith(reverse('login')))

    def test_logout_all_devices(self):
        second = Client()
        login(second, 'bob@example.com')
        self.assertEqual(UserSession.objects.filter(user=self.bob).count(), 2)
        self.c_bob.post(reverse('logout_all'))
        self.assertEqual(UserSession.objects.filter(user=self.bob).count(), 0)
        self.assertEqual(second.get(reverse('file_list')).status_code, 302)


@override_settings(GOOGLE_CLIENT_ID=CLIENT_ID, GOOGLE_CLIENT_SECRET='test-secret')
class T08_OAuthState(TestCase):
    def _start(self, c):
        r = c.get(reverse('google_login'))
        self.assertEqual(r.status_code, 302)
        self.assertIn('code_challenge_method=S256', r.url)
        return c.session['google_oauth']

    @mock.patch('accounts.google.exchange_code')
    def test_missing_or_wrong_state_rejected(self, exchange):
        for bad in ({}, {'state': 'boshqa-state'}):
            c = Client()
            self._start(c)
            r = c.get(reverse('google_callback'), {'code': 'abc', **bad})
            self.assertEqual(r.status_code, 302)
            self.assertNotIn('_auth_user_id', c.session)
        exchange.assert_not_called()
        self.assertEqual(AuditLog.objects.filter(action='google_login', result='denied').count(), 2)

    @mock.patch('accounts.google.exchange_code')
    def test_state_is_single_use(self, exchange):
        c = Client()
        flow = self._start(c)
        exchange.side_effect = google.OAuthError('stop')
        c.get(reverse('google_callback'), {'code': 'abc', 'state': flow['state']})
        c.get(reverse('google_callback'), {'code': 'abc', 'state': flow['state']})   # qayta
        self.assertEqual(exchange.call_count, 1)


@override_settings(GOOGLE_CLIENT_ID=CLIENT_ID, GOOGLE_CLIENT_SECRET='test-secret')
class T09_FakeIdToken(TestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.google_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cls.attacker_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    def token(self, key=None, alg='RS256', **overrides):
        now = int(time.time())
        claims = {'iss': 'https://accounts.google.com', 'aud': CLIENT_ID, 'sub': '1234567890',
                  'email': 'g@example.com', 'email_verified': True, 'nonce': 'N1',
                  'iat': now, 'exp': now + 600, **overrides}
        return jwt.encode(claims, key or self.google_key, algorithm=alg, headers={'kid': 'k1'})

    def verify(self, token, nonce='N1'):
        with mock.patch('accounts.google._signing_key', return_value=self.google_key.public_key()):
            return google.verify_id_token(token, nonce)

    def test_valid_token_accepted(self):
        self.assertEqual(self.verify(self.token())['sub'], '1234567890')

    def test_forged_tokens_rejected(self):
        cases = {
            'boshqa kalit bilan imzolangan': self.token(key=self.attacker_key),
            'aud boshqa': self.token(aud='attacker-client'),
            'iss boshqa': self.token(iss='https://evil.example.com'),
            'muddati o‘tgan': self.token(exp=int(time.time()) - 3600, iat=int(time.time()) - 7200),
            'email tasdiqlanmagan': self.token(email_verified=False),
            'alg=none': jwt.encode({'sub': 'x', 'aud': CLIENT_ID}, None, algorithm='none'),
            'alg=HS256': self.token(key='secret-key-that-is-long-enough-32b', alg='HS256'),
        }
        for label, tok in cases.items():
            with self.subTest(label):
                with self.assertRaises(google.OAuthError):
                    self.verify(tok)
        with self.assertRaises(google.OAuthError):
            self.verify(self.token(), nonce='boshqa-nonce')

    def test_signature_tampering_rejected(self):
        head, payload, sig = self.token().split('.')
        tampered = f'{head}.{payload}.{sig[:-4]}AAAA'
        with self.assertRaises(google.OAuthError):
            self.verify(tampered)


class T10_OpenRedirect(TestCase):
    def test_external_next_ignored(self):
        make_user('dave@example.com')
        for evil in ('https://evil.example.com/', '//evil.example.com', 'javascript:alert(1)'):
            c = Client()
            r = login(c, 'dave@example.com', next=evil)
            self.assertEqual(r.status_code, 302)
            self.assertEqual(r.url, reverse('dashboard'), evil)
        self.assertTrue(denied('open_redirect_blocked').exists())

    def test_internal_next_allowed(self):
        make_user('erin@example.com')
        r = login(Client(), 'erin@example.com', next='/profile/')
        self.assertEqual(r.url, '/profile/')


class T11_CSRF(Base):
    def test_cross_site_role_change_rejected(self):
        c = Client(enforce_csrf_checks=True)
        login_page = c.get(reverse('login'))
        c.post(reverse('login'), {'email': 'admin@example.com', 'password': PASSWORD,
                                  'csrfmiddlewaretoken': login_page.context['csrf_token']})
        # Boshqa saytdagi forma CSRF tokenni bilmaydi
        r = c.post(reverse('panel_role_grant', args=[self.bob.pk]), {'role': 'admin'})
        self.assertEqual(r.status_code, 403)
        self.assertFalse(self.bob.is_admin)
        self.assertTrue(denied('csrf_rejected').exists())

    def test_cookie_flags(self):
        cookie = self.c_bob.cookies[settings.SESSION_COOKIE_NAME]
        self.assertTrue(cookie['httponly'])
        self.assertTrue(cookie['secure'])
        self.assertEqual(cookie['samesite'], 'Lax')


class T12_VariantRule(Base):
    """ABAC: faylni faqat egasi o'chiradi va ulashadi + muddatli imzolangan havola."""

    def test_editor_cannot_delete_or_share(self):
        share(self.file, self.bob, 'editor')
        carol = make_user('carol@example.com')
        attempts = [
            ('file_delete', {}),
            ('share_add', {'email': 'carol@example.com', 'role': 'viewer'}),
            ('link_create', {'hours': 24}),
        ]
        for name, data in attempts:
            r = self.c_bob.post(reverse(name, args=[self.file.pk]), data)
            self.assertEqual(r.status_code, 403, name)
        self.assertTrue(File.objects.filter(pk=self.file.pk).exists())
        self.assertFalse(FileAccess.objects.filter(file=self.file, user=carol).exists())
        self.assertFalse(ShareLink.objects.exists())

    def test_abac_blocks_even_if_owner_role_is_misassigned(self):
        # Rol jadvaliga xato bilan "owner" yozilgan bo'lsa ham — egalik atributi tekshiriladi
        share(self.file, self.bob, 'owner')
        r = self.c_bob.post(reverse('file_delete', args=[self.file.pk]))
        self.assertEqual(r.status_code, 403)
        self.assertTrue(denied().filter(details__reason='abac:not_owner').exists())

    def test_admin_cannot_delete_users_file(self):
        r = self.c_admin.post(reverse('file_delete', args=[self.file.pk]))
        self.assertEqual(r.status_code, 404)

    def test_owner_can_delete_and_share(self):
        r = self.c_alice.post(reverse('share_add', args=[self.file.pk]),
                              {'email': 'bob@example.com', 'role': 'viewer'})
        self.assertEqual(r.status_code, 302)
        self.assertTrue(FileAccess.objects.filter(file=self.file, user=self.bob).exists())
        self.c_alice.post(reverse('file_delete', args=[self.file.pk]))
        self.assertFalse(File.objects.filter(pk=self.file.pk).exists())

    def test_share_link_valid_then_tampered(self):
        self.c_alice.post(reverse('link_create', args=[self.file.pk]), {'hours': 24})
        link = ShareLink.objects.get()
        self.assertLessEqual(link.expires_at - link.created_at, timedelta(hours=24))
        token = sharing.make_token(link)
        anon = Client()
        self.assertEqual(anon.get(reverse('shared_view', args=[token])).status_code, 200)
        self.assertEqual(anon.get(reverse('shared_download', args=[token])).status_code, 200)

        # Muddatni uzaytirish uchun payload o'zgartirildi, imzo eski
        payload, sig = token.split('.')
        raw = sharing._b64d(payload).decode().split('|')
        raw[3] = str(int(raw[3]) + 7 * 24 * 3600)
        forged = sharing._b64e('|'.join(raw).encode()) + '.' + sig
        self.assertEqual(anon.get(reverse('shared_download', args=[forged])).status_code, 404)
        # Boshqa faylning id'si qo'yilgan
        other = make_file(self.bob, 'boshqa.txt')
        raw = sharing._b64d(payload).decode().split('|')
        raw[2] = str(other.pk)
        forged = sharing._b64e('|'.join(raw).encode()) + '.' + sig
        self.assertEqual(anon.get(reverse('shared_download', args=[forged])).status_code, 404)
        self.assertTrue(denied('share_link_used').filter(details__reason='signature').exists())

    def test_share_link_max_24_hours(self):
        self.c_alice.post(reverse('link_create', args=[self.file.pk]), {'hours': 72})
        self.assertFalse(ShareLink.objects.exists())          # forma 24 dan katta qiymatni rad etadi
        link, _ = sharing.create_link(self.file, self.alice, 1000)
        self.assertLessEqual(link.expires_at - timezone.now(), timedelta(hours=24))

    def test_expired_and_revoked_links_rejected(self):
        link, token = sharing.create_link(self.file, self.alice, 24)
        ShareLink.objects.filter(pk=link.pk).update(
            created_at=timezone.now() - timedelta(hours=25), expires_at=timezone.now() - timedelta(hours=1))
        link.refresh_from_db()
        expired = sharing.make_token(link)       # imzo to'g'ri, lekin muddati o'tgan
        self.assertEqual(Client().get(reverse('shared_view', args=[expired])).status_code, 404)

        link2, token2 = sharing.create_link(self.file, self.alice, 24)
        self.c_alice.post(reverse('link_revoke', args=[self.file.pk, link2.pk]))
        self.assertEqual(Client().get(reverse('shared_view', args=[token2])).status_code, 404)

    def test_editor_cannot_revoke_link(self):
        share(self.file, self.bob, 'editor')
        link, _ = sharing.create_link(self.file, self.alice, 24)
        r = self.c_bob.post(reverse('link_revoke', args=[self.file.pk, link.pk]))
        self.assertEqual(r.status_code, 403)


# ===========================================================================
# Majburiy talablar bo'yicha qo'shimcha testlar
# ===========================================================================
class AuthRequirements(TestCase):
    def setUp(self):
        cache.clear()      # tasdiqlash xati cooldown'i testlar orasida o'tib ketmasin

    def test_A2_password_stored_as_argon2id(self):
        user = make_user('hash@example.com')
        self.assertTrue(user.password.startswith('argon2$argon2id$'))
        self.assertNotIn(PASSWORD, user.password)

    def test_A3_password_policy(self):
        for weak in ('qisqa1!', 'password123', 'qwertyuiop', '1234567890'):
            r = Client().post(reverse('register'), {'full_name': 'X', 'email': 'w@example.com',
                                                    'password1': weak, 'password2': weak})
            self.assertEqual(r.status_code, 200, weak)
        self.assertFalse(User.objects.filter(email='w@example.com').exists())

    def test_A1_register_and_login(self):
        c = Client()
        r = c.post(reverse('register'), {'full_name': 'Yangi', 'email': 'new@example.com',
                                         'password1': PASSWORD, 'password2': PASSWORD})
        self.assertEqual(r.status_code, 302)
        self.assertEqual(len(mail.outbox), 1)
        self.assertEqual(mail.outbox[0].to, ['new@example.com'])
        # Email tasdiqlanmaguncha kirib bo'lmaydi
        r = login(c, 'new@example.com')
        self.assertEqual(r.status_code, 200)
        self.assertNotIn('_auth_user_id', c.session)
        # Xatdagi havola bosiladi -> email tasdiqlanadi -> kirish mumkin
        link = re.search(r'https?://\S+', mail.outbox[0].body).group(0)
        c.get(urlparse(link).path)
        self.assertTrue(User.objects.get(email='new@example.com').email_verified)
        r = login(c, 'new@example.com')
        self.assertEqual(r.status_code, 302)
        self.assertEqual(c.get(reverse('file_list')).status_code, 200)

    def test_A1_unverified_login_blocked_and_link_resent(self):
        user = make_user('unv@example.com', verified=False)
        r = login(Client(), 'unv@example.com')
        self.assertContains(r, 'tasdiqlanmagan')
        self.assertEqual(len(mail.outbox), 1)                     # yangi havola yuborildi
        self.assertTrue(AuditLog.objects.filter(action='login_blocked', user=user).exists())
        login(Client(), 'unv@example.com')                         # cooldown: spam yo'q
        self.assertEqual(len(mail.outbox), 1)
        # Noto'g'ri parol bilan tasdiqlanmaganlik oshkor qilinmaydi va xat ketmaydi
        r = login(Client(), 'unv@example.com', password='Notogri-Parol-1!')
        self.assertNotContains(r, 'tasdiqlanmagan')
        self.assertEqual(len(mail.outbox), 1)

    def test_A1_forged_or_expired_verify_link_rejected(self):
        user = make_user('fake@example.com', verified=False)
        from django.core import signing
        forged = signing.dumps({'uid': user.pk, 'email': user.email}, salt='boshqa-salt')
        Client().get(reverse('verify_email', args=[forged]))
        user.refresh_from_db()
        self.assertFalse(user.email_verified)

    def test_A1_smtp_failure_does_not_crash_register(self):
        with mock.patch('accounts.emails._django_send_mail', side_effect=OSError('smtp down')):
            r = Client().post(reverse('register'), {'full_name': 'S', 'email': 's@example.com',
                                                    'password1': PASSWORD, 'password2': PASSWORD})
        self.assertEqual(r.status_code, 302)

    def test_A9_totp_required_and_not_reusable(self):
        import pyotp
        user = make_user('otp@example.com')
        secret = pyotp.random_base32()
        user.totp_secret, user.totp_enabled = secret, True
        user.save()
        c = Client()
        r = login(c, 'otp@example.com')
        self.assertEqual(r.url, reverse('login_2fa'))
        self.assertNotIn('_auth_user_id', c.session)      # hali kirmagan
        code = pyotp.TOTP(secret).now()
        c.post(reverse('login_2fa'), {'code': code})
        self.assertIn('_auth_user_id', c.session)
        # Xuddi shu kod ikkinchi marta qabul qilinmaydi
        c2 = Client()
        login(c2, 'otp@example.com')
        c2.post(reverse('login_2fa'), {'code': code})
        self.assertNotIn('_auth_user_id', c2.session)

    def test_A9_backup_code_single_use(self):
        from accounts import otp
        user = make_user('backup@example.com')
        user.totp_secret, user.totp_enabled = otp.new_secret(), True
        user.save()
        codes = otp.generate_backup_codes(user)
        self.assertTrue(otp.use_backup_code(user, codes[0]))
        self.assertFalse(otp.use_backup_code(user, codes[0]))

    def test_A10_password_reset(self):
        user = make_user('reset@example.com')
        c = Client()
        r1 = c.post(reverse('password_reset'), {'email': 'reset@example.com'}, follow=True)
        r2 = c.post(reverse('password_reset'), {'email': 'yoq@example.com'}, follow=True)
        msgs = lambda r: [str(m) for m in r.context['messages']]
        self.assertEqual(msgs(r1), msgs(r2))                  # email mavjudligi oshkor emas
        self.assertEqual([m.to for m in mail.outbox], [['reset@example.com'], ['yoq@example.com']])
        token = mail.outbox[0].body.split('/password-reset/')[1].split('/')[0]
        new = 'Yangi-Parol-Juda-Kuchli-7'
        c.post(reverse('password_reset_confirm', args=[token]), {'password1': new, 'password2': new})
        user.refresh_from_db()
        self.assertTrue(user.check_password(new))
        # Token ikkinchi marta ishlamaydi
        r = c.get(reverse('password_reset_confirm', args=[token]))
        self.assertEqual(r.status_code, 302)

    def test_A10_unknown_email_gets_notice_but_same_response(self):
        cache.clear()
        make_user('known@example.com')
        r1 = Client().post(reverse('password_reset'), {'email': 'known@example.com'}, follow=True)
        r2 = Client().post(reverse('password_reset'), {'email': 'nobody@example.com'}, follow=True)
        self.assertEqual([str(m) for m in r1.context['messages']], [str(m) for m in r2.context['messages']])
        self.assertEqual([m.to for m in mail.outbox], [['known@example.com'], ['nobody@example.com']])
        self.assertNotIn('/password-reset/', mail.outbox[1].body.split('Ro‘yxatdan')[0])  # tiklash havolasi yo'q
        Client().post(reverse('password_reset'), {'email': 'nobody@example.com'})       # spamga qarshi
        self.assertEqual(len(mail.outbox), 2)

    def test_A10_token_expires_after_15_minutes(self):
        from accounts import emails
        user = make_user('exp@example.com')
        raw = emails.create_reset_token(user)
        user.reset_tokens.update(expires_at=timezone.now() - timedelta(seconds=1))
        self.assertIsNone(emails.find_reset_token(raw))
        self.assertTrue(len(user.reset_tokens.first().token_hash) == 64)   # faqat xesh saqlanadi


@override_settings(GOOGLE_CLIENT_ID=CLIENT_ID, GOOGLE_CLIENT_SECRET='test-secret')
class A7_AccountLinking(TestCase):
    def _google_login(self, claims):
        c = Client()
        c.get(reverse('google_login'))
        flow = c.session['google_oauth']
        claims = {'sub': 'google-sub-1', 'name': 'G', 'email_verified': True, **claims}
        with mock.patch('accounts.google.exchange_code', return_value={'id_token': 'x'}), \
                mock.patch('accounts.google.verify_id_token', return_value=claims) as verify:
            c.get(reverse('google_callback'), {'code': 'c', 'state': flow['state']})
            verify.assert_called_once_with('x', flow['nonce'])
        return c

    def test_links_only_verified_local_account(self):
        unverified = make_user('pre@example.com', verified=False)
        c = self._google_login({'email': 'pre@example.com'})
        self.assertNotIn('_auth_user_id', c.session)
        unverified.refresh_from_db()
        self.assertIsNone(unverified.google_sub)

        verified = make_user('ok@example.com', verified=True)
        c = self._google_login({'email': 'ok@example.com', 'sub': 'google-sub-2'})
        self.assertEqual(c.session['_auth_user_id'], str(verified.pk))
        verified.refresh_from_db()
        self.assertEqual(verified.google_sub, 'google-sub-2')

    def test_new_google_user_created(self):
        c = self._google_login({'email': 'fresh@example.com', 'sub': 'google-sub-3'})
        user = User.objects.get(email='fresh@example.com')
        self.assertFalse(user.has_usable_password())
        self.assertEqual(c.session['auth_method'], 'google')


class SessionRequirements(Base):
    def test_B3_idle_timeout(self):
        s = self.c_bob.session
        s['last_activity'] = int(time.time()) - settings.SESSION_IDLE_TIMEOUT - 5
        s.save()
        r = self.c_bob.get(reverse('file_list'))
        self.assertEqual(r.status_code, 302)
        self.assertTrue(AuditLog.objects.filter(action='session_expired_idle', user=self.bob).exists())

    def test_B3_absolute_timeout(self):
        s = self.c_bob.session
        s['auth_time'] = int(time.time()) - settings.SESSION_ABSOLUTE_TIMEOUT - 5
        s.save()
        self.assertEqual(self.c_bob.get(reverse('file_list')).status_code, 302)

    def test_B4_admin_terminates_session(self):
        bob_session = UserSession.objects.get(user=self.bob)
        self.c_admin.post(reverse('panel_session_terminate', args=[bob_session.pk]))
        self.assertEqual(self.c_bob.get(reverse('file_list')).status_code, 302)


class AdminRequirements(Base):
    def test_C5_admin_cannot_change_own_roles_or_block_self(self):
        r = self.c_admin.post(reverse('panel_role_revoke', args=[self.admin.pk]), {'role': 'admin'})
        self.assertEqual(r.status_code, 403)
        r = self.c_admin.post(reverse('panel_user_block', args=[self.admin.pk]))
        self.assertEqual(r.status_code, 403)
        self.assertTrue(self.admin.is_admin)
        self.assertTrue(denied().filter(details__reason='self_modification').exists())

    def test_C5_admin_grants_and_revokes_role(self):
        self.c_admin.post(reverse('panel_role_grant', args=[self.bob.pk]), {'role': 'admin'})
        self.assertTrue(self.bob.is_admin)
        self.c_admin.post(reverse('panel_role_revoke', args=[self.bob.pk]), {'role': 'admin'})
        self.assertFalse(self.bob.is_admin)
        self.assertEqual(AuditLog.objects.filter(action='role_change').count(), 2)

    def test_C5_blocking_terminates_sessions(self):
        self.c_admin.post(reverse('panel_user_block', args=[self.bob.pk]))
        self.assertEqual(self.c_bob.get(reverse('file_list')).status_code, 302)
        self.assertEqual(login(Client(), 'bob@example.com').status_code, 200)

    def test_C2_deny_by_default_for_anonymous(self):
        anon = Client()
        for url in (reverse('file_list'), reverse('profile'), reverse('panel_users'),
                    reverse('file_detail', args=[self.file.pk])):
            r = anon.get(url)
            self.assertEqual(r.status_code, 302, url)
            self.assertTrue(r.url.startswith(reverse('login')))


class AuditRequirements(Base):
    def test_D1_events_logged_with_ip(self):
        login(Client(), 'alice@example.com', 'notogri-parol-1')
        e = AuditLog.objects.filter(action='login_failed').latest('timestamp')
        self.assertEqual(e.ip, '127.0.0.1')
        self.assertEqual(e.user, self.alice)
        for action in ('login_success',):
            self.assertTrue(AuditLog.objects.filter(action=action).exists())

    def test_D2_no_secrets_in_log(self):
        login(Client(), 'alice@example.com', 'Juda-Maxfiy-Parol-99')
        dump = ' '.join(str(e.details) + e.target for e in AuditLog.objects.all())
        self.assertNotIn('Juda-Maxfiy-Parol-99', dump)
        self.assertNotIn(PASSWORD, dump)

    def test_D1_audit_log_is_append_only(self):
        e = AuditLog.objects.first()
        with self.assertRaises(PermissionError):
            e.save()
        with self.assertRaises(PermissionError):
            e.delete()

    def test_D1_hash_chain_detects_tampering(self):
        from audit.models import verify_chain
        self.assertTrue(verify_chain()['ok'])
        victim = AuditLog.objects.filter(action='login_success').order_by('pk').first()
        # Hujumchi ORM'ni chetlab, bazadagi yozuvni to'g'ridan-to'g'ri o'zgartiradi
        AuditLog.objects.filter(pk=victim.pk).update(result='failure')
        result = verify_chain()
        self.assertFalse(result['ok'])
        self.assertEqual(result['broken_at'], victim.pk)

    def test_D1_hash_chain_detects_deleted_entry(self):
        from audit.models import verify_chain
        for _ in range(3):
            login(Client(), 'alice@example.com', 'notogri-parol-1')
        before = AuditLog.objects.count()
        middle = AuditLog.objects.order_by('pk')[2]           # oxirgisi emas, o'rtadagisi
        AuditLog.objects.filter(pk=middle.pk)._raw_delete(AuditLog.objects.db)
        self.assertEqual(AuditLog.objects.count(), before - 1, 'yozuv o‘chmadi')
        self.assertFalse(verify_chain()['ok'])


class UIPages(Base):
    """Yangi sahifalar ochiladi va faqat ruxsat etilgan ma'lumotni ko'rsatadi."""

    def test_dashboard_shows_only_own_files(self):
        bob_file = make_file(self.bob, 'bob-maxfiy.txt')
        r = self.c_alice.get(reverse('dashboard'))
        self.assertEqual(r.status_code, 200)
        self.assertContains(r, 'hisobot.pdf')
        self.assertNotContains(r, bob_file.name)

    def test_profile_shows_only_own_events(self):
        login(Client(), 'bob@example.com', 'notogri-parol-1')
        r = self.c_alice.get(reverse('profile'))
        self.assertEqual(r.status_code, 200)
        self.assertNotContains(r, 'Noto‘g‘ri parol yoki kod')

    def test_user_detail_admin_only(self):
        url = reverse('panel_user_detail', args=[self.alice.pk])
        self.assertEqual(self.c_bob.get(url).status_code, 403)
        self.assertTrue(denied().filter(user=self.bob).exists())
        r = self.c_admin.get(url)
        self.assertEqual(r.status_code, 200)
        self.assertContains(r, 'alice@example.com')

    def test_all_pages_render(self):
        pages = [reverse('dashboard'), reverse('file_list'), reverse('profile'),
                 reverse('file_detail', args=[self.file.pk]), reverse('file_edit', args=[self.file.pk]),
                 reverse('totp_setup'), reverse('change_password')]
        for url in pages:
            self.assertEqual(self.c_alice.get(url).status_code, 200, url)
        for url in (reverse('panel_users'), reverse('panel_sessions'), reverse('panel_audit'),
                    reverse('panel_user_detail', args=[self.admin.pk])):
            self.assertEqual(self.c_admin.get(url).status_code, 200, url)
        anon = Client()
        for url in (reverse('login'), reverse('register'), reverse('password_reset')):
            self.assertEqual(anon.get(url).status_code, 200, url)


class Deploy_ClientIP(TestCase):
    """Hosting proksisi ortida IP to'g'ri aniqlanadi; aks holda soxta sarlavhaga ishonilmaydi."""

    def setUp(self):
        cache.clear()
        self.addCleanup(cache.clear)
        make_user('ivan@example.com')

    def _last_ip(self):
        return AuditLog.objects.filter(action='login_failed').latest('id').ip

    def test_spoofed_header_ignored_by_default(self):
        login(Client(HTTP_X_REAL_IP='6.6.6.6', HTTP_X_FORWARDED_FOR='6.6.6.6'),
              'ivan@example.com', 'notogri-parol-123')
        self.assertEqual(self._last_ip(), '127.0.0.1')

    @override_settings(CLIENT_IP_HEADER='HTTP_X_REAL_IP')
    def test_proxy_header_used_behind_proxy(self):
        login(Client(HTTP_X_REAL_IP='203.0.113.7'), 'ivan@example.com', 'notogri-parol-123')
        self.assertEqual(self._last_ip(), '203.0.113.7')

    @override_settings(CLIENT_IP_HEADER='HTTP_X_REAL_IP')
    def test_ip_block_is_per_client_behind_proxy(self):
        c = Client(HTTP_X_REAL_IP='203.0.113.7')
        for i in range(settings.IP_MAX_FAILURES):
            login(c, f'user{i}@example.com', 'notogri-parol-123')
        r = login(c, 'ivan@example.com')                 # hujumchining IP manzili bloklangan
        self.assertNotIn('_auth_user_id', c.session)
        # boshqa mijoz (boshqa IP) bloklanmaydi — hammasi bitta proksi IP ga tushib qolmaydi
        c2 = Client(HTTP_X_REAL_IP='198.51.100.9')
        login(c2, 'ivan@example.com')
        self.assertIn('_auth_user_id', c2.session)
