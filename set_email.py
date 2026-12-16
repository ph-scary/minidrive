"""Gmail App password'ni .env ga yozadi (parol ekranda ko'rinmaydi) va sinov xati yuboradi.

Ishga tushirish:  .venv/bin/python set_email.py
"""
import getpass
import re
import smtplib
from email.message import EmailMessage
from pathlib import Path

ENV = Path(__file__).resolve().parent / '.env'

user = input('Gmail manzilingiz: ').strip()
password = re.sub(r'\s+', '', getpass.getpass('16 belgili App password (ekranda ko‘rinmaydi): '))
if len(password) != 16:
    raise SystemExit(f'Parol 16 belgi bo‘lishi kerak, siz {len(password)} ta kiritdingiz.')

print('Gmail bilan ulanish tekshirilmoqda...')
msg = EmailMessage()
msg['Subject'] = 'MiniDrive: sinov xati'
msg['From'] = f'MiniDrive <{user}>'
msg['To'] = user
msg.set_content('Email sozlamalari ishlayapti ✅')
try:
    with smtplib.SMTP('smtp.gmail.com', 587, timeout=15) as s:
        s.starttls()
        s.login(user, password)
        s.send_message(msg)
except smtplib.SMTPAuthenticationError:
    raise SystemExit('❌ Gmail parolni qabul qilmadi. App password to‘g‘ri nusxalanganini tekshiring.')

lines = [l for l in ENV.read_text().splitlines() if not l.startswith(('EMAIL_HOST_USER=', 'EMAIL_HOST_PASSWORD='))]
lines += [f'EMAIL_HOST_USER={user}', f'EMAIL_HOST_PASSWORD={password}']
ENV.write_text('\n'.join(lines) + '\n')
print(f'✅ Tayyor! .env yangilandi va {user} ga sinov xati yuborildi.')
