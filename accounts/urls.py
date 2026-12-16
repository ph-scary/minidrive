from django.urls import path

from . import views

urlpatterns = [
    path('login/', views.login_view, name='login'),
    path('privacy/', views.privacy, name='privacy'),
    path('login/2fa/', views.login_2fa, name='login_2fa'),
    path('register/', views.register_view, name='register'),
    path('logout/', views.logout_view, name='logout'),
    path('logout/all/', views.logout_all, name='logout_all'),
    path('verify-email/<str:token>/', views.verify_email, name='verify_email'),
    path('verify-email-resend/', views.resend_verification, name='resend_verification'),
    path('password-reset/', views.password_reset, name='password_reset'),
    path('password-reset/<str:token>/', views.password_reset_confirm, name='password_reset_confirm'),
    path('profile/', views.profile, name='profile'),
    path('profile/password/', views.change_password, name='change_password'),
    path('profile/sessions/<int:session_id>/revoke/', views.session_revoke, name='session_revoke'),
    path('profile/2fa/setup/', views.totp_setup, name='totp_setup'),
    path('profile/2fa/disable/', views.totp_disable, name='totp_disable'),
    path('profile/2fa/backup-codes/', views.backup_codes_regenerate, name='backup_codes_regenerate'),
    path('auth/google/login', views.google_login, name='google_login'),
    path('auth/google/callback', views.google_callback, name='google_callback'),
    path('profile/google/unlink/', views.google_unlink, name='google_unlink'),
]
