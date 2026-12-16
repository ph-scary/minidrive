from django.shortcuts import render

from .utils import log_event


def csrf_failure(request, reason=''):
    """T11: CSRF token yo'q yoki noto'g'ri bo'lgan so'rovlar rad etiladi va jurnalga yoziladi."""
    log_event(request, 'csrf_rejected', 'denied', target=request.path, reason=reason)
    return render(request, 'error.html', {
        'code': 403, 'title': 'So‘rov rad etildi',
        'message': 'CSRF tekshiruvidan o‘tmadi. Sahifani yangilab, qaytadan urinib ko‘ring.',
    }, status=403)
