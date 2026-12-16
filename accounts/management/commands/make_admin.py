from django.core.management.base import BaseCommand, CommandError

from accounts.models import Role, User, UserRole
from audit.utils import log_event


class Command(BaseCommand):
    help = 'Mavjud foydalanuvchiga "admin" tizim rolini beradi (birinchi administratorni yaratish uchun).'

    def add_arguments(self, parser):
        parser.add_argument('email')

    def handle(self, *args, email, **options):
        user = User.objects.filter(email__iexact=email).first()
        if user is None:
            raise CommandError(f'{email} topilmadi. Avval saytda ro‘yxatdan o‘ting.')
        _, created = UserRole.objects.get_or_create(user=user, role=Role.objects.get(code='admin'))
        if created:
            log_event(None, 'role_change', 'success', user=None, email='cli',
                      target=f'user:{user.pk}', subject=user.email, new_role='admin', op='grant_cli')
        self.stdout.write(self.style.SUCCESS(f'{user.email} — administrator.'))
