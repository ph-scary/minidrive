"""Email yetkazib berishni tashxislash.

    python manage.py email_check kimdir@example.com

1) SMTP sozlamalari, 2) email bazada bormi, 3) SMTP orqali sinov xati — server javobi bilan.
"""
import smtplib
from email.message import EmailMessage

from django.conf import settings
from django.core.management.base import BaseCommand

from accounts.models import User


class Command(BaseCommand):
    help = 'Email yuborishni tekshiradi va SMTP server javobini ko‘rsatadi'

    def add_arguments(self, parser):
        parser.add_argument('to')

    def handle(self, to, **opts):
        conf = settings.MAILERS['default']
        opt = conf.get('OPTIONS', {})
        self.stdout.write('1) Sozlamalar')
        self.stdout.write(f'   backend : {conf["BACKEND"]}')
        if 'smtp' not in conf['BACKEND']:
            self.stdout.write(self.style.ERROR('   SMTP yoqilmagan: .env da EMAIL_HOST_USER yo‘q — xatlar faqat logga chiqadi.'))
            return
        pwd = opt.get('password') or ''
        self.stdout.write(f'   host    : {opt.get("host")}:{opt.get("port")}  tls={opt.get("use_tls")}')
        self.stdout.write(f'   user    : {opt.get("username")}')
        self.stdout.write(f'   parol   : {len(pwd)} belgi' + ('' if len(pwd) == 16 else '  <-- 16 bo‘lishi kerak!'))
        self.stdout.write(f'   from    : {settings.DEFAULT_FROM_EMAIL}')
        self.stdout.write(f'   SITE_URL: {settings.SITE_URL}')

        self.stdout.write('\n2) Bazada')
        user = User.objects.filter(email__iexact=to).first()
        if user is None:
            self.stdout.write(self.style.WARNING(
                f'   {to} bazada YO‘Q — "Parolni unutdingizmi" bu emailga xat YUBORMAYDI (ataylab).'))
        else:
            self.stdout.write(f'   bor: faol={user.is_active}, tasdiqlangan={user.email_verified}, '
                              f'google={bool(user.google_sub)}')

        self.stdout.write('\n3) SMTP sinovi')
        msg = EmailMessage()
        msg['Subject'] = 'MiniDrive: yetkazib berish sinovi'
        msg['From'] = settings.DEFAULT_FROM_EMAIL
        msg['To'] = to
        msg.set_content('Bu xat MiniDrive serveridan sinov uchun yuborildi.')
        try:
            with smtplib.SMTP(opt['host'], int(opt['port']), timeout=20) as s:
                s.starttls()
                s.login(opt['username'], pwd)
                refused = s.send_message(msg)
                code, reply = s.noop()
        except smtplib.SMTPAuthenticationError as e:
            self.stdout.write(self.style.ERROR(f'   Gmail login rad etildi: {e.smtp_code} {e.smtp_error!r}'))
            return
        except smtplib.SMTPRecipientsRefused as e:
            self.stdout.write(self.style.ERROR(f'   Qabul qiluvchi rad etildi: {e.recipients}'))
            return
        except Exception as e:  # noqa: BLE001
            self.stdout.write(self.style.ERROR(f'   Xato: {type(e).__name__}: {e}'))
            return
        if refused:
            self.stdout.write(self.style.ERROR(f'   Rad etilgan: {refused}'))
        else:
            self.stdout.write(self.style.SUCCESS(f'   Gmail xatni qabul qildi ({code}). Endi {to} ning Inbox va Spam '
                                                 'papkasini, yuboruvchida esa "Mail Delivery Subsystem" xatini tekshiring.'))
