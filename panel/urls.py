from django.urls import path

from . import views

urlpatterns = [
    path('', views.users, name='panel_users'),
    path('users/<int:user_id>/', views.user_detail, name='panel_user_detail'),
    path('users/<int:user_id>/roles/grant/', views.role_grant, name='panel_role_grant'),
    path('users/<int:user_id>/roles/revoke/', views.role_revoke, name='panel_role_revoke'),
    path('users/<int:user_id>/block/', views.user_block, name='panel_user_block'),
    path('users/<int:user_id>/unlock/', views.user_unlock, name='panel_user_unlock'),
    path('sessions/', views.sessions, name='panel_sessions'),
    path('sessions/<int:session_id>/terminate/', views.session_terminate, name='panel_session_terminate'),
    path('audit/', views.audit, name='panel_audit'),
]
