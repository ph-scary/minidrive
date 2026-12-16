# MiniDrive — bulutli fayl ombori (19-variant)

“Foydalanishlarni boshqarish” fani bo‘yicha individual loyiha.
**Talaba:** Dexqonboyev Burxoniddin Maxmudjon o‘g‘li · **Guruh:** AMIT-KUN-AX-UZ-2402 · **Variant:** 19

| | |
|---|---|
| Tizim | Bulutli fayl ombori (mini Google Drive) |
| Rollar | Egasi, muharrir, ko‘ruvchi (+ tizim rollari: foydalanuvchi, administrator) |
| ABAC qoidasi | Faylni faqat egasi o‘chiradi va ulashadi |
| O‘ziga xos vazifa | Muddatli ulashish havolasi (HMAC bilan imzolangan token, ≤ 24 soat) |

Texnologiyalar: Python 3, Django 6.1, SQLite, argon2-cffi, PyJWT (JWKS), pyotp, qrcode.
Tayyor auth-servislar (Firebase, Auth0, django-allauth) ishlatilmagan: OAuth/OIDC, 2FA, sessiya va RBAC/ABAC mexanizmlari loyiha kodida yozilgan.

## Ishga tushirish

```bash
python -m venv .venv
source .venv/bin/activate            # Windows: .venv\Scripts\activate
pip install -r requirements.txt

cp .env.example .env                 # keyin .env ni to'ldiring (pastga qarang)
python manage.py migrate             # jadvallar + rollar/ruxsatlar matritsasi
python manage.py runserver           # http://localhost:8000
```

`.env` dagi majburiy qiymatlar:

```bash
python -c "import secrets; print(secrets.token_urlsafe(50))"   # DJANGO_SECRET_KEY uchun
python -c "import secrets; print(secrets.token_urlsafe(50))"   # SHARE_LINK_SECRET uchun
```

**Birinchi administrator:** saytda ro‘yxatdan o‘ting, keyin:

```bash
python manage.py make_admin sizning@email.uz
```

Email xatlari (tasdiqlash, parolni tiklash): `.env` da `EMAIL_HOST_USER` va `EMAIL_HOST_PASSWORD` berilsa — haqiqiy SMTP orqali yuboriladi (Gmail “App password”), berilmasa — **server konsoliga** chiqadi.

Parol bilan ro‘yxatdan o‘tgan foydalanuvchi **emailni tasdiqlamaguncha kira olmaydi**: kirishga urinsa, yangi tasdiqlash havolasi yuboriladi (daqiqasiga ko‘pi bilan 1 ta). Google orqali kirganlarning emaili Google tomonidan tasdiqlangan hisoblanadi.

> Saytni `http://localhost:8000` orqali oching. Cookie `Secure` bayrog‘i bilan beriladi; brauzerlar uni faqat `localhost` uchun oddiy HTTP orqali qabul qiladi.

**Serverga joylash (PythonAnywhere, bepul):** [`docs/DEPLOY.md`](docs/DEPLOY.md). Serverda `DEBUG=False`, HTTPS majburiy, mijoz IP manzili hosting proksisining `X-Real-IP` sarlavhasidan olinadi (`BEHIND_PROXY=True`).

## Google orqali kirishni sozlash

1. [Google Cloud Console](https://console.cloud.google.com/) → APIs & Services → **OAuth consent screen** (External, test foydalanuvchi sifatida o‘z emailingizni qo‘shing).
2. **Credentials → Create credentials → OAuth client ID → Web application**.
3. Authorized redirect URI: `http://localhost:8000/auth/google/callback`
4. Client ID va Client secret ni `.env` ga yozing (`GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`).

## Testlar

```bash
python manage.py test tests -v 2
```

63 ta avtomatik test, jumladan T1–T12 xavfsizlik ssenariylari (`tests/test_security.py`).

## Sahifalar

| Manzil | Kim uchun | Nima bor |
|---|---|---|
| `/login/`, `/register/` | hamma | Kirish, ro‘yxatdan o‘tish, Google bilan kirish, parolni tiklash |
| `/` | foydalanuvchi | Bosh sahifa: statistika, so‘nggi fayllar, xavfsizlik holati, so‘nggi faollik |
| `/files/` | foydalanuvchi | Fayllar ro‘yxati va yuklash; `/files/<id>/` — ulashish, rollar, 24 soatlik havolalar |
| `/profile/` | foydalanuvchi | Profil, parol, 2FA, Google, faol sessiyalar, shaxsiy faollik tarixi |
| `/panel/` | administrator | Foydalanuvchilar; `/panel/users/<id>/` — rol berish/olish, bloklash, sessiyalar |
| `/panel/sessions/`, `/panel/audit/` | administrator | Barcha sessiyalar; audit jurnali va xesh-zanjir holati |
| `/s/<token>/` | havolasi borlar | Ulashilgan faylni login qilmasdan yuklab olish |

## Tuzilma

```
accounts/   autentifikatsiya: model, Argon2id, brute-force, 2FA, parol tiklash, Google OAuth+PKCE, sessiyalar
  google.py        OAuth 2.0 + PKCE, state/nonce, id_token tekshiruvi (JWKS)
  security.py      bloklash, sessiya ochish/yopish, open redirect himoyasi
  middleware.py    harakatsizlik/absolyut muddat, bekor qilingan sessiyalar
  otp.py           TOTP va zaxira kodlar
  migrations/0002_seed_rbac.py   rol × ruxsat matritsasi
drive/      fayllar: RBAC + ABAC (permissions.py), imzolangan havolalar (sharing.py)
panel/      administrator paneli: rollar, bloklash, sessiyalar, audit
audit/      audit jurnali (append-only, SHA-256 xesh-zanjir + logs/audit.log)
tests/      xavfsizlik testlari T1–T12
docs/       hisobot qoralamasi
```

## Xavfsizlik bo‘yicha eslatma

`.env`, `db.sqlite3`, `storage/` va `logs/` `.gitignore` da ko‘rsatilgan, repozitoriyga tushmaydi. `client_secret` faqat `.env` da saqlanadi.
