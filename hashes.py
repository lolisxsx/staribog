#!/usr/bin/env python3
"""SHA-256 и HMAC-SHA-256: сравнение, лавинный эффект, проверка подмены."""
import hashlib
import hmac
import secrets


def sha(data):
    return hashlib.sha256(data).hexdigest()


def mac(key, data):
    return hmac.new(key, data, hashlib.sha256).hexdigest()


original = "Перевести 100 рублей".encode()
changed = "Перевести 900 рублей".encode()
key = secrets.token_bytes(32)          # новый случайный ключ, в файлы не пишется

print("SHA-256 исходного:   ", sha(original))
print("SHA-256 изменённого: ", sha(changed))
diff = bin(int(sha(original), 16) ^ int(sha(changed), 16)).count("1")
print(f"Различаются {diff} бит из 256 (лавинный эффект)\n")

tag = mac(key, original)
print("HMAC исходного:      ", tag)
# compare_digest сравнивает за постоянное время
print("Проверка исходного:  ", hmac.compare_digest(tag, mac(key, original)))
print("Проверка изменённого:", hmac.compare_digest(tag, mac(key, changed)))
print("Проверка чужим ключом:", hmac.compare_digest(tag, mac(secrets.token_bytes(32), original)))
