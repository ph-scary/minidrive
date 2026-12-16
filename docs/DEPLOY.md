# MiniDrive'ni PythonAnywhere'ga joylash

Bepul "Beginner" akkaunt yetadi. Baza (SQLite), yuklangan fayllar (`storage/`) va jurnal diskda doimiy saqlanadi.

Quyida `USERNAME` o'rniga PythonAnywhere username'ingizni yozing (masalan `minidrive-dexqonboyev`).
Sayt manzili: `https://USERNAME.pythonanywhere.com`

## 1. Kodni serverga olish

PythonAnywhere → **Consoles** → **Bash**:

```bash
git clone https://github.com/GITHUB_LOGIN/minidrive.git ~/minidrive
cd ~/minidrive
mkvirtualenv --python=python3.13 minidrive      # Django 6.1 uchun Python 3.12+ kerak
pip install -r requirements.txt
```

> GitHub bo'lmasa: loyihani zip qilib **Files** bo'limidan yuklang va `unzip` qiling.
> `.env`, `db.sqlite3`, `storage/`, `.venv/` ni zipga qo'shmang.

## 2. `.env` faylini yaratish (maxfiy kalitlar — faqat serverda)

Yangi kalitlar yarating (lokal kalitlarni ishlatmang):

```bash
python -c "import secrets; print(secrets.token_urlsafe(50))"   # DJANGO_SECRET_KEY uchun
python -c "import secrets; print(secrets.token_urlsafe(50))"   # SHARE_LINK_SECRET uchun
nano ~/minidrive/.env
```

`.env` mazmuni:

```
DJANGO_SECRET_KEY=<1-kalit>
SHARE_LINK_SECRET=<2-kalit>
DJANGO_DEBUG=False
DJANGO_ALLOWED_HOSTS=USERNAME.pythonanywhere.com
SITE_URL=https://USERNAME.pythonanywhere.com
BEHIND_PROXY=True
SECURE_SSL_REDIRECT=True
SECURE_HSTS_SECONDS=3600
COOKIE_SECURE=True

GOOGLE_CLIENT_ID=<Google Cloud Console'dan>
GOOGLE_CLIENT_SECRET=<Google Cloud Console'dan>
GOOGLE_REDIRECT_URI=https://USERNAME.pythonanywhere.com/auth/google/callback
```

```bash
chmod 600 ~/minidrive/.env
```

## 3. Baza va static fayllar

```bash
cd ~/minidrive
python manage.py migrate          # jadvallar + rol/ruxsat matritsasi
python manage.py collectstatic --noinput
python manage.py test tests       # serverda ham hammasi OK bo'lishi kerak
```

## 4. Web ilova

**Web** → **Add a new web app** → **Manual configuration** (Django emas!) → **Python 3.13**.

So'ng Web sahifasida:

| Bo'lim | Qiymat |
|---|---|
| Source code | `/home/USERNAME/minidrive` |
| Working directory | `/home/USERNAME/minidrive` |
| Virtualenv | `/home/USERNAME/.virtualenvs/minidrive` |
| Static files: URL `/static/` | Directory `/home/USERNAME/minidrive/staticfiles` |
| Force HTTPS | **Enabled** |

**WSGI configuration file** havolasini bosing, ichidagi hamma narsani o'chirib, quyidagini yozing:

```python
import os
import sys

path = '/home/USERNAME/minidrive'
if path not in sys.path:
    sys.path.insert(0, path)

os.environ['DJANGO_SETTINGS_MODULE'] = 'project.settings'

from django.core.wsgi import get_wsgi_application
application = get_wsgi_application()
```

**Reload** tugmasini bosing va `https://USERNAME.pythonanywhere.com` ni oching.

## 5. Birinchi administrator

Saytda ro'yxatdan o'ting, keyin Bash konsolida:

```bash
cd ~/minidrive && workon minidrive
python manage.py make_admin sizning@email.uz
```

## 6. Google OAuth

Google Cloud Console → APIs & Services → Credentials → OAuth client → **Authorized redirect URIs** ga qo'shing:

```
https://USERNAME.pythonanywhere.com/auth/google/callback
```

(localhost manzilini o'chirmang — lokal ishlash uchun kerak.)

## Email xatlari

Ro'yxatdan o'tganlar emailni tasdiqlamaguncha kira olmaydi, shuning uchun xatlar haqiqatan yuborilishi kerak.
Bepul PythonAnywhere akkaunti faqat **Gmail SMTP** orqali xat yubora oladi.

1. Gmail akkauntida 2-bosqichli tekshiruvni yoqing: https://myaccount.google.com/security
2. https://myaccount.google.com/apppasswords → nom: `MiniDrive` → 16 belgili parol beriladi.
3. Serverdagi `~/minidrive/.env` ga qo'shing (parol bo'shliqlarsiz):

```
EMAIL_HOST_USER=sizning.gmail@gmail.com
EMAIL_HOST_PASSWORD=abcdefghijklmnop
```

4. Web → **Reload**.

`EMAIL_HOST_USER` berilmasa, xatlar jo'natilmaydi, **server logiga** yoziladi (Web → Log files → Server log).
SMTP xatosi ham o'sha yerga yoziladi.

## Kodni yangilash

```bash
cd ~/minidrive && workon minidrive
git pull
pip install -r requirements.txt
python manage.py migrate
python manage.py collectstatic --noinput
```

So'ng Web → **Reload**. Baza va yuklangan fayllar o'zgarmaydi.

## Muhim

* Oyiga bir marta: Web → **Run until 1 month from today** (aks holda sayt to'xtaydi, ma'lumotlar o'chmaydi).
* Zaxira nusxa: Files → `minidrive/db.sqlite3` ni yuklab oling.
* Xato bo'lsa: Web → Log files → **Error log**.
