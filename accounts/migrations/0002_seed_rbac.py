"""C1: rollar, ruxsatlar va rol × ruxsat matritsasi bazaga yoziladi.

| Ruxsat               | owner | editor | viewer | user | admin |
|----------------------|:-----:|:------:|:------:|:----:|:-----:|
| file.read            |   +   |   +    |   +    |      |       |
| file.download        |   +   |   +    |   +    |      |       |
| file.update          |   +   |   +    |        |      |       |
| file.delete          |  +*   |        |        |      |       |
| file.share           |  +*   |        |        |      |       |
| file.share_link      |  +*   |        |        |      |       |
| file.create          |       |        |        |  +   |   +   |
| admin.users.manage   |       |        |        |      |   +   |
| admin.roles.manage   |       |        |        |      |   +   |
| admin.sessions.manage|       |        |        |      |   +   |
| admin.audit.read     |       |        |        |      |   +   |

* — qo'shimcha ABAC sharti: file.owner_id = user.id (drive/permissions.py).
"""
from django.db import migrations

ROLES = [
    ('owner', 'Egasi', 'file'),
    ('editor', 'Muharrir', 'file'),
    ('viewer', 'Ko‘ruvchi', 'file'),
    ('user', 'Foydalanuvchi', 'system'),
    ('admin', 'Administrator', 'system'),
]

PERMISSIONS = {
    'file.read': 'Fayl ma’lumotlarini ko‘rish',
    'file.download': 'Faylni yuklab olish',
    'file.update': 'Fayl nomi/izohini o‘zgartirish, yangi versiya yuklash',
    'file.delete': 'Faylni o‘chirish',
    'file.share': 'Faylni foydalanuvchilarga ulashish, rollarni boshqarish',
    'file.share_link': 'Muddatli ulashish havolasini yaratish/bekor qilish',
    'file.create': 'Yangi fayl yuklash',
    'admin.users.manage': 'Foydalanuvchilarni ko‘rish, bloklash',
    'admin.roles.manage': 'Tizim rollarini berish/olish',
    'admin.sessions.manage': 'Faol sessiyalarni ko‘rish va yakunlash',
    'admin.audit.read': 'Audit jurnalini o‘qish',
}

MATRIX = {
    'owner': ['file.read', 'file.download', 'file.update', 'file.delete', 'file.share', 'file.share_link'],
    'editor': ['file.read', 'file.download', 'file.update'],
    'viewer': ['file.read', 'file.download'],
    'user': ['file.create'],
    'admin': ['file.create', 'admin.users.manage', 'admin.roles.manage',
              'admin.sessions.manage', 'admin.audit.read'],
}


def seed(apps, schema_editor):
    Role = apps.get_model('accounts', 'Role')
    Permission = apps.get_model('accounts', 'Permission')
    RolePermission = apps.get_model('accounts', 'RolePermission')
    roles = {code: Role.objects.update_or_create(code=code, defaults={'name': name, 'scope': scope})[0]
             for code, name, scope in ROLES}
    perms = {code: Permission.objects.update_or_create(code=code, defaults={'description': d})[0]
             for code, d in PERMISSIONS.items()}
    for role_code, perm_codes in MATRIX.items():
        for p in perm_codes:
            RolePermission.objects.get_or_create(role=roles[role_code], permission=perms[p])


def unseed(apps, schema_editor):
    apps.get_model('accounts', 'Role').objects.filter(code__in=[r[0] for r in ROLES]).delete()
    apps.get_model('accounts', 'Permission').objects.filter(code__in=PERMISSIONS).delete()


class Migration(migrations.Migration):
    dependencies = [('accounts', '0001_initial')]
    operations = [migrations.RunPython(seed, unseed)]
