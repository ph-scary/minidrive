from django.contrib.auth.decorators import login_not_required
from django.shortcuts import render


@login_not_required
def forbidden(request, exception=None):
    return render(request, 'error.html', {'code': 403, 'title': 'Ruxsat yo‘q',
                                          'message': 'Bu amalni bajarish uchun ruxsatingiz yo‘q.'}, status=403)


@login_not_required
def not_found(request, exception=None):
    return render(request, 'error.html', {'code': 404, 'title': 'Topilmadi',
                                          'message': 'So‘ralgan sahifa topilmadi.'}, status=404)


@login_not_required
def server_error(request):
    return render(request, 'error.html', {'code': 500, 'title': 'Server xatosi',
                                          'message': 'Kutilmagan xato yuz berdi.'}, status=500)
