"""Audit jurnaliga xesh-zanjir qo'shish: mavjud yozuvlar uchun zanjir tartib bo'yicha hisoblanadi."""
import django.utils.timezone
from django.db import migrations, models


def build_chain(apps, schema_editor):
    from audit.models import GENESIS_HASH, compute_hash
    AuditLog = apps.get_model('audit', 'AuditLog')
    prev = GENESIS_HASH
    for entry in AuditLog.objects.order_by('pk'):
        digest = compute_hash(prev, entry)
        AuditLog.objects.filter(pk=entry.pk).update(prev_hash=prev, hash=digest)
        prev = digest


class Migration(migrations.Migration):

    dependencies = [
        ('audit', '0001_initial'),
    ]

    operations = [
        migrations.AlterModelOptions(name='auditlog', options={'ordering': ['-timestamp', '-id']}),
        migrations.AlterField(
            model_name='auditlog', name='timestamp',
            field=models.DateTimeField(db_index=True, default=django.utils.timezone.now),
        ),
        migrations.AddField(
            model_name='auditlog', name='prev_hash',
            field=models.CharField(blank=True, editable=False, max_length=64),
        ),
        migrations.AddField(
            model_name='auditlog', name='hash',
            field=models.CharField(blank=True, editable=False, max_length=64),
        ),
        migrations.RunPython(build_chain, migrations.RunPython.noop),
    ]
