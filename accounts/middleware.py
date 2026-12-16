import time

from django.conf import settings
from django.contrib import messages
from django.utils import timezone

from .models import UserSession
from .security import logout_current


class SessionSecurityMiddleware:
    """B3: harakatsizlik va absolyut muddat; B4: boshqa qurilmadan yoki admin tomonidan
    bekor qilingan sessiya darhol yaroqsiz bo'ladi."""

    LAST_SEEN_UPDATE = 60   # UserSession.last_seen ni har daqiqada yangilash

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        if request.user.is_authenticated:
            reason = self._check(request)
            if reason:
                logout_current(request, reason=reason)
                messages.warning(request, 'Sessiya tugadi. Iltimos, qaytadan kiring.')
        return self.get_response(request)

    def _check(self, request):
        session = request.session
        now = int(time.time())

        record = UserSession.objects.filter(
            session_key=session.session_key, user=request.user).first()
        if record is None:
            return 'session_revoked'

        auth_time = session.get('auth_time', 0)
        last_activity = session.get('last_activity', 0)
        if now - auth_time > settings.SESSION_ABSOLUTE_TIMEOUT:
            return 'session_expired_absolute'
        if now - last_activity > settings.SESSION_IDLE_TIMEOUT:
            return 'session_expired_idle'

        session['last_activity'] = now
        if (timezone.now() - record.last_seen).total_seconds() > self.LAST_SEEN_UPDATE:
            UserSession.objects.filter(pk=record.pk).update(last_seen=timezone.now())
        return None

