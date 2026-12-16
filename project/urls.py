"""URL konfiguratsiyasi. Django admin ulanmagan: barcha boshqaruv /panel/ orqali,
audit va ruxsat tekshiruvlari bilan amalga oshiriladi."""
from django.urls import include, path

urlpatterns = [
    path('', include('accounts.urls')),
    path('panel/', include('panel.urls')),
    path('', include('drive.urls')),
]

handler403 = 'project.errors.forbidden'
handler404 = 'project.errors.not_found'
handler500 = 'project.errors.server_error'
