from django import forms
from django.contrib.auth.password_validation import validate_password

from .models import User


class LoginForm(forms.Form):
    email = forms.EmailField(label='Email', widget=forms.EmailInput(attrs={'autocomplete': 'username', 'autofocus': True}))
    password = forms.CharField(label='Parol', strip=False,
                               widget=forms.PasswordInput(attrs={'autocomplete': 'current-password'}))


class _PasswordPairMixin:
    user_for_validation = None

    def clean(self):
        cleaned = super().clean()
        p1, p2 = cleaned.get('password1'), cleaned.get('password2')
        if p1 and p2 and p1 != p2:
            self.add_error('password2', 'Parollar mos kelmadi.')
        if p1:
            try:
                validate_password(p1, self.user_for_validation or self._probe_user(cleaned))
            except forms.ValidationError as e:
                self.add_error('password1', e)
        return cleaned

    def _probe_user(self, cleaned):
        return User(email=cleaned.get('email', ''), full_name=cleaned.get('full_name', ''))


class RegisterForm(_PasswordPairMixin, forms.Form):
    full_name = forms.CharField(label='To‘liq ism', max_length=150)
    email = forms.EmailField(label='Email')
    password1 = forms.CharField(label='Parol', strip=False,
                                widget=forms.PasswordInput(attrs={'autocomplete': 'new-password'}),
                                help_text='Kamida 10 belgi; keng tarqalgan parollar qabul qilinmaydi.')
    password2 = forms.CharField(label='Parolni takrorlang', strip=False,
                                widget=forms.PasswordInput(attrs={'autocomplete': 'new-password'}))


class SetPasswordForm(_PasswordPairMixin, forms.Form):
    password1 = forms.CharField(label='Yangi parol', strip=False,
                                widget=forms.PasswordInput(attrs={'autocomplete': 'new-password'}),
                                help_text='Kamida 10 belgi; keng tarqalgan parollar qabul qilinmaydi.')
    password2 = forms.CharField(label='Yangi parolni takrorlang', strip=False,
                                widget=forms.PasswordInput(attrs={'autocomplete': 'new-password'}))

    def __init__(self, user, *args, **kwargs):
        self.user_for_validation = user
        super().__init__(*args, **kwargs)


class ChangePasswordForm(SetPasswordForm):
    current_password = forms.CharField(label='Joriy parol', strip=False,
                                       widget=forms.PasswordInput(attrs={'autocomplete': 'current-password'}))
    field_order = ['current_password', 'password1', 'password2']

    def clean_current_password(self):
        value = self.cleaned_data['current_password']
        if not self.user_for_validation.check_password(value):
            raise forms.ValidationError('Joriy parol noto‘g‘ri.')
        return value


class EmailForm(forms.Form):
    email = forms.EmailField(label='Email')


class OTPForm(forms.Form):
    code = forms.CharField(label='Kod', max_length=20,
                           widget=forms.TextInput(attrs={'autocomplete': 'one-time-code', 'inputmode': 'numeric',
                                                         'autofocus': True}))


class ProfileForm(forms.ModelForm):
    """T4: faqat full_name maydoni qabul qilinadi; so'rovga role, is_active, email kabi
    maydonlar qo'shilsa ham ModelForm ularni e'tiborsiz qoldiradi (mass assignment'ga qarshi)."""

    class Meta:
        model = User
        fields = ['full_name']
