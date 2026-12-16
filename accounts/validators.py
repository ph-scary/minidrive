from django.core.exceptions import ValidationError

# A3: Django'ning 20 000 talik ro'yxatiga qo'shimcha — mahalliy keng tarqalgan parollar
LOCAL_COMMON = {
    'parol123456', 'uzbekistan', 'uzbekiston', 'toshkent123', 'tashkent123', 'samarqand1',
    'qwertyuiop', '1234567890', '0987654321', 'parolparol', 'assalomu alaykum',
    'minidrive123', 'googledrive', 'password12', 'admin12345', 'salomsalom',
}


class LocalCommonPasswordValidator:
    def validate(self, password, user=None):
        if password.lower().strip() in LOCAL_COMMON:
            raise ValidationError('Bu parol juda keng tarqalgan.', code='password_too_common')
        if len(set(password)) < 4:
            raise ValidationError('Parolda kamida 4 xil belgi bo‘lishi kerak.', code='password_low_variety')
        if len(password) > 128:
            raise ValidationError('Parol 128 belgidan oshmasligi kerak.', code='password_too_long')

    def get_help_text(self):
        return 'Parol keng tarqalgan parollar ro‘yxatida bo‘lmasligi kerak.'
