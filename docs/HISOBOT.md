# “Foydalanishlarni boshqarish” fani bo‘yicha individual loyiha hisoboti

**Mavzu:** “Bulutli fayl ombori (mini Google Drive)” tizimida autentifikatsiya va avtorizatsiya
**Talaba:** Dexqonboyev Burxoniddin Maxmudjon o‘g‘li
**Guruh:** AMIT-KUN-AX-UZ-2402 · **Variant:** 19
**O‘qituvchi:** katta o‘qituvchi O.N. Bozorov
**Mirzo Ulug‘bek nomidagi O‘zbekiston Milliy universiteti, Axborot xavfsizligi kafedrasi**

---

## 1. Variant tavsifi

**MiniDrive** — foydalanuvchilar fayl yuklaydigan, ularni boshqa foydalanuvchilarga rol berib ulashadigan va vaqtinchalik ommaviy havola yaratadigan veb-tizim. Loyihada asosiy e’tibor biznes-funksiyalarga emas, kirish nazoratiga qaratilgan.

### 1.1. Subyektlar (kim?)

| Subyekt | Tavsif |
|---|---|
| Anonim foydalanuvchi | Tizimga kirmagan. Faqat login, ro‘yxatdan o‘tish, parol tiklash va ulashish havolasi sahifalarini ocha oladi |
| Foydalanuvchi (`user`) | Ro‘yxatdan o‘tgan har bir shaxs. Fayl yuklay oladi |
| Administrator (`admin`) | Foydalanuvchilarni boshqaradi, tizim rollarini beradi, sessiyalar va auditni ko‘radi |
| Ulashish havolasi egasi | Login qilmagan, lekin yaroqli imzolangan token bilan bitta faylni yuklab oladi |

### 1.2. Obyektlar (nima?)

| Obyekt | Jadval | Tavsif |
|---|---|---|
| Fayl | `drive_file` | Diskda tasodifiy nom bilan, public bo‘lmagan `storage/` papkasida saqlanadi |
| Kirish huquqi | `drive_fileaccess` | (fayl, foydalanuvchi, rol) uchligi |
| Ulashish havolasi | `drive_sharelink` | Muddatli havola: muddati, bekor qilinganligi, ishlatilish soni |
| Foydalanuvchi akkaunti | `accounts_user` | Profil, 2FA, bloklash holati |
| Sessiya | `django_session`, `accounts_usersession` | Server tomonidagi sessiyalar |
| Audit jurnali | `audit_auditlog` | Faqat qo‘shish mumkin bo‘lgan jurnal |

### 1.3. Rollar

Rollar ikki darajada:

* **Fayl darajasidagi rollar** (variant talabi): **Egasi** (`owner`), **Muharrir** (`editor`), **Ko‘ruvchi** (`viewer`). Bitta foydalanuvchi bir faylda egasi, boshqasida ko‘ruvchi bo‘lishi mumkin.
* **Tizim darajasidagi rollar:** **Foydalanuvchi** (`user`) va **Administrator** (`admin`).

Administrator boshqa foydalanuvchilarning fayllarini ko‘ra olmaydi va o‘chira olmaydi. Bu *eng kam imtiyoz* tamoyiliga mos: admin hisobni boshqaradi, lekin fayl mazmuniga kira olmaydi.

---

## 2. Ruxsatlar matritsasi va ABAC qoidasi

### 2.1. Rol × resurs × amal matritsasi

Matritsa bazada saqlanadi (`accounts_role`, `accounts_permission`, `accounts_rolepermission`). Uni `accounts/migrations/0002_seed_rbac.py` migratsiyasi to‘ldiradi.

| Resurs | Amal (ruxsat kodi) | Egasi | Muharrir | Ko‘ruvchi | Foydalanuvchi | Admin |
|---|---|:-:|:-:|:-:|:-:|:-:|
| Fayl | Ko‘rish — `file.read` | ✅ | ✅ | ✅ | — | — |
| Fayl | Yuklab olish — `file.download` | ✅ | ✅ | ✅ | — | — |
| Fayl | Tahrirlash, yangi versiya — `file.update` | ✅ | ✅ | ❌ | — | — |
| Fayl | O‘chirish — `file.delete` | ✅\* | ❌ | ❌ | — | — |
| Kirish huquqi | Ulashish, rol berish/olish — `file.share` | ✅\* | ❌ | ❌ | — | — |
| Ulashish havolasi | Yaratish/bekor qilish — `file.share_link` | ✅\* | ❌ | ❌ | — | — |
| Fayl | Yangi fayl yuklash — `file.create` | — | — | — | ✅ | ✅ |
| Foydalanuvchi | Ko‘rish, bloklash — `admin.users.manage` | — | — | — | ❌ | ✅ |
| Tizim roli | Berish/olish — `admin.roles.manage` | — | — | — | ❌ | ✅\*\* |
| Sessiya | Ko‘rish, yakunlash — `admin.sessions.manage` | — | — | — | ❌ | ✅ |
| Audit jurnali | O‘qish — `admin.audit.read` | — | — | — | ❌ | ✅ |

\* qo‘shimcha ABAC sharti: `file.owner_id = user.id`
\*\* o‘ziga nisbatan taqiqlangan: admin o‘z rolini o‘zgartira olmaydi va o‘zini bloklay olmaydi (C5)

Matritsada yo‘q har qanday (rol, amal) juftligi rad etiladi (*deny by default*).

### 2.2. ABAC qoidasining formal yozuvi (C4)

> **Faylni faqat egasi o‘chiradi va ulashadi.**

```
OWNER_ONLY = { file.delete, file.share, file.share_link }

ruxsat(u, f, a) =
      u.is_authenticated ∧ u.is_active
    ∧ ∃ r : FileAccess(f, u, r)              -- obyekt darajasi (C3)
    ∧ (r, a) ∈ RolePermission                -- RBAC (C2)
    ∧ ( a ∉ OWNER_ONLY  ∨  f.owner_id = u.id )   -- ABAC (C4)
```

Bu yerda `f.owner_id` resursning **atributi** bo‘lib, rol jadvalidan alohida saqlanadi. Shuning uchun xato yoki hujum natijasida `FileAccess` jadvalida boshqa foydalanuvchiga `owner` roli yozilib qolsa ham, u faylni o‘chira yoki ulasha olmaydi. Bu holat T12 testida tekshirilgan (`test_abac_blocks_even_if_owner_role_is_misassigned`).

### 2.3. O‘ziga xos vazifa: muddatli ulashish havolasi

```
token   = base64url(payload) "." base64url( HMAC-SHA256(SHARE_LINK_SECRET, payload) )
payload = "v1|<link_id>|<file_id>|<expires_unix>"

yaroqli(token) =  imzo_to‘g‘ri (constant-time)
               ∧  expires > hozir
               ∧  expires − created ≤ 24 soat
               ∧  ShareLink(link_id) mavjud ∧ revoked_at = NULL
               ∧  ShareLink.file_id = file_id ∧ ShareLink.expires = expires
```

* Havolani faqat fayl egasi yaratadi (ABAC: `file.share_link`). Muddati 1 soatdan 24 soatgacha.
* Token bazada saqlanmaydi, u imzo orqali tekshiriladi. Egasi havolani muddatidan oldin bekor qila oladi (`revoked_at`).
* Imzo kaliti `SHARE_LINK_SECRET` `SECRET_KEY` dan alohida. Uni almashtirsangiz, barcha havolalar birdaniga bekor bo‘ladi.

---

## 3. Autentifikatsiya oqimlari

### 3.1. Login/parol bilan kirish (A1, A2, A3, A8, B2)

```mermaid
sequenceDiagram
    actor U as Foydalanuvchi
    participant S as Server
    participant DB as Baza
    U->>S: POST /login (email, parol, csrf)
    S->>S: IP bloklanganmi? hisob bloklanganmi? (A8)
    S->>DB: email bo‘yicha foydalanuvchi
    S->>S: Argon2id tekshiruvi (foydalanuvchi bo‘lmasa ham — vaqt teng)
    alt parol noto‘g‘ri
        S->>DB: failed_login_count++ (5-xatodan: 30 s → 1 daq → 5 daq → 15 daq blok)
        S->>DB: audit: login_failed
        S-->>U: "Email yoki parol noto‘g‘ri"
    else email tasdiqlanmagan
        S->>U: emailga yangi tasdiqlash havolasi (daqiqasiga 1 ta)
        S->>DB: audit: login_blocked (email_unverified)
        S-->>U: "Email manzilingiz hali tasdiqlanmagan"
    else 2FA yoqilgan
        S->>S: session.cycle_key(), pending_2fa (5 daqiqa)
        S-->>U: 302 /login/2fa
    else muvaffaqiyatli
        S->>S: session.cycle_key() + login() — yangi sessiya ID (B2)
        S->>DB: UserSession yozuvi, audit: login_success
        S-->>U: 302 / (Set-Cookie: HttpOnly, Secure, SameSite=Lax)
    end
```

**Email tasdiqlash.** Ro‘yxatdan o‘tgandan keyin kiritilgan emailga imzolangan havola (`signing.dumps`, 24 soat) yuboriladi. Havola bosilmaguncha parol bilan kirish rad etiladi. Shu tufayli mavjud bo‘lmagan yoki begona email bilan akkaunt ochib bo‘lmaydi. Google orqali kiruvchilarning emaili `email_verified=true` bo‘lgani uchun tasdiqlangan hisoblanadi.

**Brute-force himoyasi (A8): bosqichma-bosqich oshib boruvchi bloklash.** Ketma-ket 4 ta xato urinishgacha hisob bloklanmaydi. 5-xato urinishdan boshlab bloklash muddati har safar oshadi:

| Ketma-ket xato | Bloklash muddati |
|---|---|
| 1–4 | bloklanmaydi |
| 5 | 30 soniya |
| 6 | 1 daqiqa |
| 7 | 5 daqiqa |
| 8 va undan ko‘p | 15 daqiqa (yuqori chegara) |

* Bloklash muddati tugagach hisoblagich nolga tushmaydi: keyingi xato urinish navbatdagi, uzunroq bosqichga o‘tkazadi. Hisoblagich faqat muvaffaqiyatli kirish, parolni tiklash yoki administrator qulfni ochganda nolga tushadi.
* Bloklash davomida to‘g‘ri parol ham rad etiladi (`login_blocked`), bu urinishlar hisoblagichni oshirmaydi. Foydalanuvchiga qolgan vaqt ko‘rsatiladi: "… 30 soniyadan keyin qayta urinib ko‘ring".
* Afzalligi: tasodifan adashgan foydalanuvchi uzoq kutmaydi, hujumchi uchun esa har bir keyingi urinish tobora qimmatlashadi (soatiga bir necha urinishdan oshmaydi).
* Mavjud bo‘lmagan email uchun ham aynan shu sxema keshda qo‘llanadi, shuning uchun bloklash xabaridan email mavjudligini aniqlab bo‘lmaydi.
* Qo‘shimcha ravishda bitta IP manzildan 15 daqiqada 20 ta xato urinish bo‘lsa, IP vaqtincha bloklanadi (ko‘p hisobni sinashga qarshi).
* Jurnalga har bir xato `login_failed` (urinish raqami bilan) va har bir bloklash `account_locked` (necha soniyaga) sifatida yoziladi.

### 3.2. Google OAuth 2.0 + PKCE (A4–A7)

```mermaid
sequenceDiagram
    actor U as Brauzer
    participant S as Server (MiniDrive)
    participant G as Google
    U->>S: GET /auth/google/login
    S->>S: state, nonce, code_verifier yaratish, sessiyada saqlash
    S-->>U: 302 → Google (state, nonce, code_challenge=S256(verifier))
    U->>G: Login + rozilik
    G-->>U: 302 → /auth/google/callback?code&state
    U->>S: GET /auth/google/callback?code&state
    S->>S: (5) state == sessiyadagi state? (compare_digest, bir martalik)
    S->>G: POST /token (code, code_verifier, client_id, client_secret)
    G-->>S: id_token, access_token
    S->>G: JWKS (kalitlar keshlanadi)
    S->>S: (8) imzo RS256, iss, aud, exp, nonce, email_verified
    S->>S: sub bo‘yicha qidirish → email bo‘yicha bog‘lash (A7) → yangi akkaunt
    S->>S: 2FA? → yangi sessiya ID, HttpOnly cookie
    S-->>U: 302 /
```

**A7, akkauntlarni bog‘lash qoidasi:**

1. `google_sub` bo‘yicha foydalanuvchi topilsa, tizimga kiritiladi.
2. Shu email bilan parolli akkaunt mavjud bo‘lsa, ikkala tomonda ham email tasdiqlangan bo‘lishi shart: Google tomonda `email_verified = true`, mahalliy akkauntda `User.email_verified = true`. Mahalliy email tasdiqlanmagan bo‘lsa, bog‘lash **rad etiladi**. Bu “pre-account hijacking” hujumidan himoya qiladi: hujumchi qurbonning emaili bilan oldindan parolli akkaunt ochib qo‘ya olmaydi.
3. Akkaunt topilmasa, yangi akkaunt yaratiladi (parolsiz, `email_verified = true`).
4. Profil sahifasidan bog‘lash (`?link=1`) ham mumkin. Bunda foydalanuvchi allaqachon tizimda bo‘ladi, sessiyadagi `link_user_id` esa tekshiriladi.

### 3.3. Ikki faktorli autentifikatsiya, TOTP (A9)

```mermaid
sequenceDiagram
    actor U as Foydalanuvchi
    participant S as Server
    U->>S: /profile/2fa/setup
    S->>S: 160 bitli secret (sessiyada, hali saqlanmagan)
    S-->>U: QR kod (otpauth://totp/MiniDrive:email?secret=...)
    U->>S: Authenticator ilovasidagi 6 xonali kod
    S->>S: TOTP(secret, ±30 s) to‘g‘rimi?
    S->>S: secret ni saqlash, 10 ta zaxira kod (Argon2 xesh)
    S-->>U: Zaxira kodlar (bir marta ko‘rsatiladi)
    Note over U,S: Keyingi kirishlarda: parol/Google → /login/2fa → TOTP yoki zaxira kod
```

* Bir marta ishlatilgan TOTP kodi (`totp_last_step`) qayta qabul qilinmaydi (replay’ga qarshi).
* 2FA bosqichidagi xato kodlar ham brute-force hisoblagichiga qo‘shiladi.

### 3.4. Parolni tiklash (A10)

```mermaid
sequenceDiagram
    actor U as Foydalanuvchi
    participant S as Server
    participant M as Email
    U->>S: POST /password-reset (email)
    alt email mavjud
        S->>S: eski tokenlarni bekor qilish, token = random(256 bit)
        S->>S: bazaga SHA-256(token), expires = +15 daqiqa
        S->>M: havola /password-reset/<token>
    end
    S-->>U: Bir xil javob: "Agar email ro‘yxatdan o‘tgan bo‘lsa..."
    U->>S: GET/POST /password-reset/<token> (yangi parol)
    S->>S: xesh bo‘yicha qidirish, used_at = NULL, expires > hozir
    S->>S: set_password (Argon2id), used_at = hozir, barcha sessiyalarni yakunlash
```

---

## 4. Ma’lumotlar bazasi sxemasi (ER diagramma)

```mermaid
erDiagram
    USER ||--o{ USER_ROLE : "tizim roli"
    ROLE ||--o{ USER_ROLE : ""
    ROLE ||--o{ ROLE_PERMISSION : ""
    PERMISSION ||--o{ ROLE_PERMISSION : ""
    USER ||--o{ FILE : "egasi (owner_id)"
    FILE ||--o{ FILE_ACCESS : ""
    USER ||--o{ FILE_ACCESS : ""
    ROLE ||--o{ FILE_ACCESS : "fayl roli"
    FILE ||--o{ SHARE_LINK : ""
    USER ||--o{ USER_SESSION : ""
    USER ||--o{ PASSWORD_RESET_TOKEN : ""
    USER ||--o{ BACKUP_CODE : ""
    USER ||--o{ AUDIT_LOG : ""

    USER {
        int id PK
        string email UK
        string password "argon2id xesh"
        bool is_active
        bool email_verified
        string google_sub UK
        int failed_login_count
        datetime locked_until
        string totp_secret
        bool totp_enabled
        bigint totp_last_step
    }
    ROLE { int id PK
        string code UK "owner/editor/viewer/user/admin"
        string scope "file/system" }
    PERMISSION { int id PK
        string code UK "file.delete ..." }
    ROLE_PERMISSION { int role_id FK
        int permission_id FK }
    USER_ROLE { int user_id FK
        int role_id FK
        int granted_by FK }
    FILE { uuid id PK
        int owner_id FK
        string name
        string storage_name UK
        bigint size }
    FILE_ACCESS { int id PK
        uuid file_id FK
        int user_id FK
        int role_id FK }
    SHARE_LINK { uuid id PK
        uuid file_id FK
        datetime expires_at
        datetime revoked_at
        int use_count }
    USER_SESSION { int id PK
        string session_key UK
        string ip
        string auth_method
        datetime last_seen }
    PASSWORD_RESET_TOKEN { int id PK
        string token_hash UK "sha256"
        datetime expires_at
        datetime used_at }
    BACKUP_CODE { int id PK
        string code_hash
        datetime used_at }
    AUDIT_LOG { int id PK
        datetime timestamp
        int user_id FK
        string ip
        string action
        string result
        json details }
```

---

## 5. Asosiy kod fragmentlari

### 5.1. Parolni xeshlash (A2) — `accounts/hashers.py`, `project/settings.py`

```python
PASSWORD_HASHERS = ['accounts.hashers.StrongArgon2PasswordHasher']

class StrongArgon2PasswordHasher(Argon2PasswordHasher):
    time_cost = 3          # iteratsiyalar
    memory_cost = 65536    # 64 MiB — GPU/ASIC hujumlarini qimmatlashtiradi
    parallelism = 4
```

Bazadagi ko‘rinish: `argon2$argon2id$v=19$m=65536,t=3,p=4$<salt>$<hash>`. Har bir parol uchun tasodifiy salt yaratiladi.

### 5.2. id_token tekshiruvi (A5) — `accounts/google.py`

```python
def verify_id_token(id_token, expected_nonce):
    key = _jwks_client.get_signing_key_from_jwt(id_token).key     # JWKS, kid bo'yicha
    claims = jwt.decode(
        id_token, key,
        algorithms=['RS256'],                  # "none" va HS256 qabul qilinmaydi
        audience=settings.GOOGLE_CLIENT_ID,    # aud
        issuer=ISSUERS,                        # iss
        options={'require': ['iss', 'aud', 'exp', 'iat', 'sub', 'nonce']},
    )
    if not hmac.compare_digest(str(claims.get('nonce', '')), expected_nonce):
        raise OAuthError('nonce mos kelmadi')
    if claims.get('email_verified') is not True:
        raise OAuthError('Google email tasdiqlanmagan')
    return claims
```

### 5.3. state tekshiruvi (A6) — `accounts/google.py`

```python
def pop_flow(request):
    flow = request.session.pop('google_oauth', None)      # bir martalik
    if not flow or time.time() - flow['created'] > FLOW_TTL:
        raise OAuthError(...)
    return flow

def validate_state(flow, received_state):
    if not received_state or not hmac.compare_digest(flow['state'], received_state):
        raise OAuthError('state mos kelmadi')
```

### 5.4. Avtorizatsiya dekoratori: RBAC + ABAC + obyekt darajasi — `drive/permissions.py`

```python
def check_file_permission(user, file, perm_code):
    access = FileAccess.objects.filter(file=file, user=user).first()   # C3
    if access is None:
        return Decision(False, 'no_access')
    if not role_allows(access.role, perm_code):                         # C2 (RBAC)
        return Decision(False, f'rbac:{access.role.code}')
    if perm_code in OWNER_ONLY_ACTIONS and file.owner_id != user.pk:   # C4 (ABAC)
        return Decision(False, 'abac:not_owner')
    return Decision(True, 'ok', access)

@require_POST
@file_permission_required('file.delete')
def file_delete(request, file, access): ...
```

Fayl topilmasa yoki foydalanuvchida unga umuman kirish bo‘lmasa, **404** qaytariladi: fayl mavjudligi oshkor qilinmaydi. Kirish bor-u, aynan shu amalga ruxsat bo‘lmasa, **403** qaytariladi. Ikkala holat ham auditga `permission_denied` sifatida yoziladi.

### 5.5. Deny by default (C2) — `project/settings.py`

```python
MIDDLEWARE = [ ...,
    'accounts.middleware.SessionSecurityMiddleware',
    'django.contrib.auth.middleware.LoginRequiredMiddleware',   # hamma view login talab qiladi
]
```

Ochiq sahifalar `@login_not_required` bilan **aniq** belgilangan: login, register, password_reset, google_callback va `/s/<token>`.

### 5.6. Sessiya xavfsizligi (B1–B4)

```python
SESSION_COOKIE_HTTPONLY = True;  SESSION_COOKIE_SECURE = True;  SESSION_COOKIE_SAMESITE = 'Lax'
SESSION_IDLE_TIMEOUT = 15 * 60;  SESSION_ABSOLUTE_TIMEOUT = 8 * 60 * 60
```

* `complete_login()` funksiyasi `request.session.cycle_key()` ni chaqiradi (B2).
* `SessionSecurityMiddleware` har so‘rovda uchta narsani tekshiradi: `UserSession` yozuvi mavjudmi (admin yoki “barcha qurilmalardan chiqish” bekor qilmaganmi), harakatsizlik muddati va absolyut muddat (B3).
* Logout `session.flush()` ni chaqiradi: sessiya bazadan o‘chiriladi (B4).
* **B5:** loyihada JWT ishlatilmagan. Server tomonidagi sessiya tanlangan, chunki uni darhol bekor qilish mumkin. Google’dan kelgan id_token esa faqat bir marta, kirish paytida tekshiriladi va saqlanmaydi.

### 5.7. Audit (D1, D2) — `audit/utils.py`

```python
SENSITIVE_KEYS = {'password', 'token', 'id_token', 'access_token', 'code', 'code_verifier',
                  'secret', 'client_secret', 'totp', 'state', 'nonce', 'session_key', ...}

def log_event(request, action, result, user=None, target='', email='', **details):
    AuditLog.objects.create(user=..., ip=get_client_ip(request), action=action,
                            result=result, target=target, details=sanitize(details))
    logger.info(json.dumps(...))      # logs/audit.log
```

`AuditLog.save()` va `delete()` mavjud yozuvni o‘zgartirishni taqiqlaydi (append-only).

**Jurnalni o‘zgartirishdan himoya — xesh-zanjir** (`audit/models.py`). Har bir yozuv oldingi yozuvning xeshini o‘z ichiga oladi:

```python
hash_n = SHA-256(hash_{n-1} || canonical_json(id, vaqt, user_id, email, ip, hodisa, natija, obyekt, tafsilot))
```

`verify_chain()` zanjirni boshidan tekshiradi. Yozuv bazada to‘g‘ridan-to‘g‘ri (SQL orqali) o‘zgartirilsa yoki o‘rtadan o‘chirilsa, “Audit jurnali” sahifasida “Zanjir buzilgan: #N yozuvdan boshlab” degan ogohlantirish chiqadi. Oxirgi yozuvlarni kesib tashlashni zanjirning o‘zi aniqlay olmaydi, shuning uchun har bir yozuvning `id` va `hash` qiymati `logs/audit.log` fayliga ham yoziladi va solishtirish mumkin.

Jurnalga yoziladigan hodisalar: `login_success`, `login_failed`, `account_locked`, `logout`, `logout_all_devices`, `session_expired_*`, `role_change`, `permission_denied`, `csrf_rejected`, `open_redirect_blocked`, `google_login`, `google_link`, `2fa_*`, `password_reset*`, `file_*`, `share_link_*`, `user_blocked`.

---

## 6. Xavfsizlik testlari (T1–T12)

Har bir ssenariy `tests/test_security.py` da avtomatlashtirilgan:
`python manage.py test tests -v 2` → **69 ta test, barchasi o‘tdi (OK)**.
Himoyada qo‘lda takrorlash uchun “Qo‘lda tekshirish” ustunidagi amallarni Burp Suite, DevTools yoki curl orqali bajaring.

| № | Ssenariy | Qo‘lda tekshirish | Kutilgan natija | Haqiqiy natija | Dalil (avtomatik test) |
|---|---|---|---|---|---|
| T1 | IDOR | Bob sessiyasi bilan `/files/<Alice fayli UUID>/download/` | 403 yoki 404 | **404**, audit `permission_denied / no_access` | `T01_IDOR` |
| T2 | Vertikal huquq oshirish | Oddiy foydalanuvchi bilan `GET /panel/`, `POST /panel/users/<id>/roles/grant/ role=admin` | 403 + audit | **403**, audit `rbac:system` | `T02_VerticalEscalation` |
| T3 | Gorizontal huquq oshirish | Bob o‘z fayli o‘rniga Alice faylini tahrirlaydi/o‘chiradi; ko‘ruvchi tahrirlaydi | 403 | Begona fayl uchun **404**, ko‘ruvchi uchun **403** | `T03_HorizontalEscalation` |
| T4 | Mass assignment | `/profile/` so‘roviga `role=admin&is_active=on&email=...`, fayl tahririga `owner=<id>`, ulashishga `role=owner` | Maydon e’tiborsiz qoldiriladi | E’tiborsiz qoldirildi, auditda `ignored_fields` | `T04_MassAssignment` |
| T5 | Brute-force | 10 ta noto‘g‘ri parol | Bloklash/kechikish | 5-urinishdan bloklash (30 s → 1 daq → 5 daq → 15 daq), bloklash davomida to‘g‘ri parol ham rad etiladi | `T05_BruteForce` |
| T6 | Session fixation | Kirishdan oldingi va keyingi `sessionid` cookie | ID o‘zgaradi | O‘zgardi | `T06_SessionFixation` |
| T7 | Logout’dan keyin sessiya | Eski cookie bilan `GET /` | 401 / login sahifasi | **302 → /login/** | `T07_SessionAfterLogout` |
| T8 | OAuth state | `/auth/google/callback?code=x` (state’siz) yoki `state=boshqa` | Kirish rad etiladi | Rad etildi, token endpointiga so‘rov yuborilmadi | `T08_OAuthState` |
| T9 | Soxta id_token | Boshqa kalit, boshqa aud/iss, muddati o‘tgan, `alg=none`, `alg=HS256`, nonce boshqa | Kirish rad etiladi | Barcha 9 holat rad etildi | `T09_FakeIdToken` |
| T10 | Open redirect | `/login/?next=https://evil.example.com` | Faqat oq ro‘yxatdagi manzillar | `/` ga yo‘naltirildi, audit `open_redirect_blocked` | `T10_OpenRedirect` |
| T11 | CSRF | Boshqa sahifadan admin rol formasini token’siz yuborish | So‘rov rad etiladi | **403**, audit `csrf_rejected` | `T11_CSRF` |
| T12 | Variant qoidasini chetlab o‘tish | (a) Muharrir faylni o‘chiradi/ulashadi/havola yaratadi; (b) muharrirga `owner` roli yozib qo‘yilgan; (c) admin begona faylni o‘chiradi; (d) token payload’ida muddat/fayl ID o‘zgartirilgan; (e) muddati o‘tgan va bekor qilingan havola; (f) 72 soatlik havola so‘rash | Qoida buzilmaydi | (a) 403, (b) 403 `abac:not_owner`, (c) 404, (d) 404 `signature`, (e) 404, (f) rad etildi | `T12_VariantRule` |

Qo‘shimcha testlar: A1, A2 (`argon2$argon2id$`), A3, A7 (tasdiqlanmagan akkauntni bog‘lash rad etiladi), A9 (TOTP replay, zaxira kod bir martalik), A10 (bir xil javob, 15 daqiqa, bir martalik), B3 (harakatsizlik, absolyut muddat), B4 (admin sessiyani yakunlaydi), C2 (anonim → login), C5 (o‘z rolini o‘zgartira olmaydi), D1/D2 (IP yoziladi, parol yozilmaydi, jurnal append-only, xesh-zanjir o‘zgartirilgan va o‘chirilgan yozuvni aniqlaydi), interfeys sahifalari (bosh sahifa va profil faqat o‘z ma’lumotini ko‘rsatadi, foydalanuvchi sahifasi faqat admin uchun).

### 6.1. Dalillar

Testlar `localhost` da ishlayotgan tizimga qarshi **haqiqiy `curl` so‘rovlari** bilan o‘tkazildi. Har bir rasmda yuborilgan so‘rov, server javobi (status, `Location`, `Set-Cookie`, sahifa sarlavhasi va xabari) hamda audit jurnalining `audit_auditlog` jadvaliga tushgan yozuvi ko‘rsatilgan.

Sinov uchun foydalanuvchilar: **Alice** — `maxfiy-hisobot.txt` faylining egasi, **Bob** — faylga hech qanday roli yo‘q, **Carol** — ko‘ruvchi (viewer), **Dave** — muharrir (editor), **Admin** — administrator. Parollar va CSRF tokenlar rasmlarda `***` va `…` bilan yashirilgan.

#### T1 — IDOR

![T1 — IDOR](img/t01.png)

Brauzerda Bob ko‘radigan sahifa: fayl mavjudligi ham oshkor qilinmaydi.

![T1 — Bob uchun 404 sahifasi](img/ui_t01_bob_file.png)

#### T2 — Vertikal huquq oshirish

![T2 — Vertikal huquq oshirish](img/t02.png)

![T2 — Bob admin panelini ochganda](img/ui_t02_bob_panel.png)

#### T3 — Gorizontal huquq oshirish

![T3 — Gorizontal huquq oshirish](img/t03.png)

#### T4 — Mass assignment

![T4 — Mass assignment](img/t04.png)

#### T5 — Brute-force

![T5 — Brute-force](img/t05.png)

![T5 — Brauzerda bloklash xabari](img/ui_t05_lock.png)

#### T6 — Session fixation

![T6 — Session fixation](img/t06.png)

#### T7 — Logout’dan keyin sessiya

![T7 — Logout’dan keyin sessiya](img/t07.png)

#### T8 — OAuth state

![T8 — OAuth state](img/t08.png)

#### T9 — Soxta id_token

![T9 — Soxta id_token](img/t09.png)

#### T10 — Open redirect

![T10 — Open redirect](img/t10.png)

#### T11 — CSRF

![T11 — CSRF](img/t11.png)

#### T12 — Variant qoidasini chetlab o‘tish

![T12 — Variant qoidasi](img/t12.png)

Fayl egasi (Alice) ko‘radigan sahifa: rollar, ulashish va muddatli havolalar.

![T12 — Alice fayl sahifasi](img/ui_t12_alice_file.png)

#### Audit jurnali (admin paneli)

Yuqoridagi testlardan keyingi `/panel/audit/` sahifasi. Xesh-zanjir butunligi tekshiriladi.

![Audit jurnali](img/ui_audit.png)

Faqat rad etilgan so‘rovlar (`?result=denied`):

![Audit jurnali — rad etilganlar](img/ui_audit_denied.png)

#### Avtomatik testlar

![Avtomatik testlar natijasi](img/tests.png)

---

## 7. Topilgan kamchiliklar va tuzatishlar (oldin / keyin)

Quyida ishlab chiqish jarayonida ko‘rib chiqilgan va tuzatilgan zaif yondashuvlar keltirilgan. “Oldin” ustuni birinchi, sodda variantni ko‘rsatadi.

| № | Muammo | Oldin | Keyin |
|---|---|---|---|
| 1 | Email mavjudligini oshkor qilish (login) | Mavjud bo‘lmagan email uchun parol tekshirilmasdi. Javob tezroq kelardi, bloklash xabari esa faqat mavjud akkauntlarda chiqardi | `check_password_constant_time()`: Argon2 har doim hisoblanadi. Mavjud bo‘lmagan email uchun ham keshda hisoblagich yuritiladi, xabar bir xil |
| 2 | Ro‘yxatdan o‘tishda email enumeration | “Bu email band” xabari chiqardi | Javob bir xil, egasiga “kimdir ro‘yxatdan o‘tishga urindi” xati yuboriladi |
| 3 | IDOR: 403 orqali fayl mavjudligini aniqlash | Begona fayl uchun 403 qaytardi, ya’ni UUID mavjudligi bilinardi | Kirish umuman bo‘lmasa 404 qaytaradi. 403 faqat rol yetishmaganda |
| 4 | ABAC faqat rolga tayangan | `role == owner` bo‘lsa o‘chirishga ruxsat berilardi | Qo‘shimcha `file.owner_id == user.id` sharti qo‘shildi (T12-b) |
| 5 | TOTP kodini qayta ishlatish | Bir xil kod 30–90 soniya ichida qayta qabul qilinardi | `totp_last_step`: ishlatilgan qadam qayta qabul qilinmaydi |
| 6 | Pre-account hijacking (A7) | Google email’i mos kelsa, istalgan parolli akkauntga avtomatik bog‘lanardi | Mahalliy email ham tasdiqlangan bo‘lishi shart |
| 7 | Parol tiklashdan keyin eski sessiyalar | Parol o‘zgarardi, lekin hujumchining sessiyasi ochiq qolardi | Parol tiklanganda yoki o‘zgartirilganda barcha sessiyalar yakunlanadi |
| 8 | Yuklangan faylni brauzerda bajarish (stored XSS) | Fayl asl `Content-Type` bilan inline berilardi | `application/octet-stream` + `attachment` + `nosniff` + CSP |
| 9 | Ulashish orqali `owner` rolini berish | Forma `role` qiymatini tekshirmasdan saqlardi | Faqat `editor` va `viewer`. Boshqa qiymat 403 va auditga yoziladi |
| 10 | Audit jurnalini bazada yashirincha o‘zgartirish | Ilova o‘zgartirishni taqiqlardi, lekin SQL orqali `UPDATE audit_auditlog` qilinsa, buni hech narsa sezmasdi | Xesh-zanjir: har bir yozuv oldingisining SHA-256 xeshiga bog‘langan, buzilish panelda ko‘rinadi (`test_D1_hash_chain_detects_tampering`) |
| 11 | Email haqiqiyligi tekshirilmasdi | Istalgan, hatto mavjud bo‘lmagan email bilan ro‘yxatdan o‘tib, darhol tizimga kirish mumkin edi. Tasdiqlash xati faqat server konsoliga chiqardi | Xat haqiqiy SMTP (Gmail) orqali yuboriladi. Havola bosilmaguncha parol bilan kirish rad etiladi (`login_blocked / email_unverified`), yangi havola qayta yuboriladi (daqiqasiga 1 ta). Parol tiklash havolasi ham email egaligini tasdiqlaydi |

**11-tuzatish dalili** (oldin bu so‘rovlarda ikkinchi qadamda kirish muvaffaqiyatli bo‘lardi):

![Email tasdiqlash](img/email.png)

---

## 8. Xulosa: cheklovlar va yaxshilash yo‘llari

Loyihada 22 ta majburiy talab amalga oshirildi. Autentifikatsiya qatlamida login/parol (Argon2id), Google OAuth 2.0 + PKCE bilan id_token’ni to‘liq tekshirish, TOTP 2FA, brute-force himoyasi va xavfsiz parol tiklash bor. Avtorizatsiya RBAC (matritsa bazada saqlanadi), obyekt darajasidagi tekshiruv va variantning ABAC qoidasidan iborat. Har bir endpoint server tomonida tekshiriladi.

**Cheklovlar:**

1. IP bo‘yicha hisoblagich `LocMemCache` da saqlanadi. U bitta jarayon ichida ishlaydi va server qayta ishga tushganda o‘chadi. Ishlab chiqarishda Redis kerak.
2. TOTP secret bazada ochiq ko‘rinishda turadi. Ilova kaliti bilan shifrlash (masalan, Fernet/KMS) kerak.
3. Email xatlari Gmail SMTP orqali yuboriladi (kuniga ~500 ta xat chegarasi). Katta yuklamada tranzaksion email xizmati (SendGrid, Amazon SES) va SPF/DKIM sozlangan o‘z domeni kerak.
4. Yuklangan fayllar antivirus bilan tekshirilmaydi va diskda shifrlanmaydi.
5. SQLite parallel yozishda cheklangan. Ishlab chiqarishda PostgreSQL tavsiya etiladi.
6. Audit jurnali xesh-zanjir bilan himoyalangan: o‘zgartirilgan yoki o‘rtadan o‘chirilgan yozuv aniqlanadi. Lekin bazaga to‘liq kirishi bor odam butun zanjirni qaytadan hisoblab chiqishi mumkin. Yaxshilash yo‘li: zanjirning oxirgi xeshini vaqti-vaqti bilan tashqi joyga (SIEM, alohida server) yuborish.
7. Ulashish havolasi tokeni URL ichida turadi va brauzer tarixida qoladi. Referrer-Policy `same-origin` qilingan, lekin havolani ishonchli kanal orqali yuborish kerak.

**Yaxshilash yo‘llari:** WebAuthn/passkey qo‘llab-quvvatlash, yangi qurilmadan kirilganda email orqali ogohlantirish, ulashish havolasiga ixtiyoriy parol va yuklab olishlar sonini cheklash, papkalar va ruxsatlarning papkadan merosga o‘tishi (ierarxik ACL).
