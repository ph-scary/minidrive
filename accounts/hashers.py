from django.contrib.auth.hashers import Argon2PasswordHasher


class StrongArgon2PasswordHasher(Argon2PasswordHasher):
    """A2: Argon2id (Django Argon2PasswordHasher argon2id variantidan foydalanadi).

    Parametrlar OWASP tavsiyasidan yuqori: 64 MiB xotira, 3 iteratsiya.
    Har bir parol uchun tasodifiy salt avtomatik yaratiladi.
    Bazadagi ko'rinish: argon2$argon2id$v=19$m=65536,t=3,p=4$<salt>$<hash>
    """
    time_cost = 3
    memory_cost = 65536
    parallelism = 4
