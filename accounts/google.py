"""A4–A6: Google OAuth 2.0 Authorization Code + PKCE va OpenID Connect id_token tekshiruvi.

Tayyor auth-servis ishlatilmaydi: har bir qadam shu faylda ko'rinadi.

Oqim:
  1. build_authorization_url(): state, nonce, code_verifier yaratiladi va sessiyada saqlanadi;
     brauzer Google'ga state + nonce + code_challenge(S256) bilan yo'naltiriladi.
  2. Google callback'ga ?code=...&state=... bilan qaytaradi.
  3. validate_state(): state sessiyadagi qiymat bilan solishtiriladi (5-qadam, CSRF'ga qarshi).
  4. exchange_code(): code + code_verifier + client_secret token endpointiga yuboriladi.
  5. verify_id_token(): imzo (JWKS), iss, aud, exp, nonce, email_verified (8-qadam).
"""
import base64
import hashlib
import hmac
import json
import secrets
import time
import urllib.error
import urllib.parse
import urllib.request

import jwt
from django.conf import settings

AUTH_ENDPOINT = 'https://accounts.google.com/o/oauth2/v2/auth'
TOKEN_ENDPOINT = 'https://oauth2.googleapis.com/token'
JWKS_URI = 'https://www.googleapis.com/oauth2/v3/certs'
ISSUERS = ('https://accounts.google.com', 'accounts.google.com')
SCOPE = 'openid email profile'
FLOW_TTL = 10 * 60          # state/nonce/verifier 10 daqiqa amal qiladi

_jwks_client = jwt.PyJWKClient(JWKS_URI, cache_keys=True, lifespan=3600, timeout=10)


class OAuthError(Exception):
    """Google orqali kirish rad etilganda ko'tariladi. Matni foydalanuvchiga ko'rsatilmaydi."""


def is_configured():
    return bool(settings.GOOGLE_CLIENT_ID and settings.GOOGLE_CLIENT_SECRET)


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b'=').decode('ascii')


def pkce_pair():
    verifier = secrets.token_urlsafe(64)                       # 86 belgi (43–128 oralig'ida)
    challenge = _b64url(hashlib.sha256(verifier.encode('ascii')).digest())
    return verifier, challenge


def build_authorization_url(request, mode='login', next_url=''):
    state = secrets.token_urlsafe(32)
    nonce = secrets.token_urlsafe(32)
    verifier, challenge = pkce_pair()

    request.session['google_oauth'] = {
        'state': state,
        'nonce': nonce,
        'code_verifier': verifier,
        'created': int(time.time()),
        'mode': mode,                       # login yoki link (profildan bog'lash)
        'link_user_id': request.user.pk if mode == 'link' else None,
        'next': next_url,
    }
    params = {
        'client_id': settings.GOOGLE_CLIENT_ID,
        'redirect_uri': settings.GOOGLE_REDIRECT_URI,     # qat'iy, sozlamadan — foydalanuvchidan emas
        'response_type': 'code',
        'scope': SCOPE,
        'state': state,
        'nonce': nonce,
        'code_challenge': challenge,
        'code_challenge_method': 'S256',
        'prompt': 'select_account',
    }
    return f'{AUTH_ENDPOINT}?{urllib.parse.urlencode(params)}'


def pop_flow(request):
    """Sessiyadagi oqim ma'lumotlarini oladi va darhol o'chiradi (bir martalik)."""
    flow = request.session.pop('google_oauth', None)
    if not flow:
        raise OAuthError('Sessiyada OAuth oqimi topilmadi')
    if time.time() - flow['created'] > FLOW_TTL:
        raise OAuthError('OAuth oqimi muddati tugagan')
    return flow


def validate_state(flow, received_state):
    """A6 / T8: state bo'lmasa yoki mos kelmasa — kirish rad etiladi."""
    if not received_state or not hmac.compare_digest(flow['state'], received_state):
        raise OAuthError('state mos kelmadi')


def exchange_code(code, code_verifier):
    data = urllib.parse.urlencode({
        'grant_type': 'authorization_code',
        'code': code,
        'code_verifier': code_verifier,
        'client_id': settings.GOOGLE_CLIENT_ID,
        'client_secret': settings.GOOGLE_CLIENT_SECRET,
        'redirect_uri': settings.GOOGLE_REDIRECT_URI,
    }).encode()
    req = urllib.request.Request(TOKEN_ENDPOINT, data=data, method='POST',
                                 headers={'Content-Type': 'application/x-www-form-urlencoded'})
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            payload = json.loads(resp.read().decode())
    except (urllib.error.URLError, ValueError) as exc:
        raise OAuthError(f'Token almashinuvi muvaffaqiyatsiz: {type(exc).__name__}') from exc
    if 'id_token' not in payload:
        raise OAuthError('Javobda id_token yo‘q')
    return payload


def _signing_key(id_token):
    """JWKS dan token sarlavhasidagi kid bo'yicha Google ochiq kalitini oladi."""
    return _jwks_client.get_signing_key_from_jwt(id_token).key


def verify_id_token(id_token, expected_nonce):
    """A5 / T9: id_token server tomonida to'liq tekshiriladi."""
    try:
        key = _signing_key(id_token)
        claims = jwt.decode(
            id_token,
            key,
            algorithms=['RS256'],                  # alg qat'iy: "none" yoki HS256 qabul qilinmaydi
            audience=settings.GOOGLE_CLIENT_ID,    # aud — aynan bizning client_id
            issuer=ISSUERS,                        # iss — faqat Google
            leeway=30,
            options={'require': ['iss', 'aud', 'exp', 'iat', 'sub', 'nonce']},  # exp majburiy
        )
    except jwt.PyJWTError as exc:
        raise OAuthError(f'id_token yaroqsiz: {type(exc).__name__}') from exc

    if not hmac.compare_digest(str(claims.get('nonce', '')), expected_nonce):
        raise OAuthError('nonce mos kelmadi')          # replay'ga qarshi
    if claims.get('email_verified') is not True:
        raise OAuthError('Google email tasdiqlanmagan')
    if not claims.get('email'):
        raise OAuthError('email yo‘q')
    return claims
