from django.urls import path

from . import views

urlpatterns = [
    path('', views.dashboard, name='dashboard'),
    path('files/', views.file_list, name='file_list'),
    path('files/upload/', views.file_upload, name='file_upload'),
    path('files/<uuid:file_id>/', views.file_detail, name='file_detail'),
    path('files/<uuid:file_id>/download/', views.file_download, name='file_download'),
    path('files/<uuid:file_id>/edit/', views.file_edit, name='file_edit'),
    path('files/<uuid:file_id>/delete/', views.file_delete, name='file_delete'),
    path('files/<uuid:file_id>/share/', views.share_add, name='share_add'),
    path('files/<uuid:file_id>/share/<int:access_id>/update/', views.share_update, name='share_update'),
    path('files/<uuid:file_id>/share/<int:access_id>/remove/', views.share_remove, name='share_remove'),
    path('files/<uuid:file_id>/links/', views.link_create, name='link_create'),
    path('files/<uuid:file_id>/links/<uuid:link_id>/revoke/', views.link_revoke, name='link_revoke'),
    path('s/<str:token>/', views.shared_view, name='shared_view'),
    path('s/<str:token>/download/', views.shared_download, name='shared_download'),
]
