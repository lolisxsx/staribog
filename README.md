# Криптография и TLS

Домашнее задание, пара 9. Нужны Python 3.9+ и OpenSSL 3 (Linux, macOS с Homebrew или WSL).

## Запуск

```sh
./make_certs.sh          # ключи и сертификаты в certs/ (в git не попадают)
python3 hashes.py        # SHA-256 и HMAC
python3 https_server.py  # https://localhost:8443
```

В другом терминале:

```sh
curl --cacert certs/root.crt https://localhost:8443/
openssl s_client -connect 127.0.0.1:8443 -servername localhost \
  -CAfile certs/root.crt -verify_hostname localhost -showcerts </dev/null
python3 audit.py localhost 8443 certs/root.crt
python3 audit.py example.com      # аудит настоящего сайта
```

## 1. Хеши и HMAC

SHA-256 вычисляется без ключа: тот, кто подменил данные, может пересчитать и хеш. HMAC требует секретный ключ, поэтому подтверждает и целостность, и то, что отправитель знает ключ.

```
SHA-256 исходного:    0bf3697fabc4eeb146310469df9236fbffee6ccbe659e3abf0ef9c869a50d674
SHA-256 изменённого:  768e4a2e2e373e2e3d33251c3d9ca541b78eaf4f0a56c6b69b6520dc45142af2
Различаются 127 бит из 256 (лавинный эффект)

HMAC исходного:       0e6c3086e9ecf4b41147a840463ab6c118662581cd19d2955171c16d6aa0f4bb
Проверка исходного:   True
Проверка изменённого: False
Проверка чужим ключом: False
```

## 2. Самоподписанный сертификат

```
subject=CN = localhost
issuer=CN = localhost
notBefore=Dec 26 18:24:32 2026 GMT
notAfter=Dec 26 18:24:32 2027 GMT
X509v3 Subject Alternative Name: 
    DNS:localhost, IP Address:127.0.0.1
serial=19561B4E7107FE3E6E5509A3326A3D204CAF4F11
sha256 Fingerprint=F3:5A:34:7E:87:03:DD:05:75:6E:97:09:0C:FE:CF:E4:A0:52:CC:84:81:AA:32:E0:75:15:18:D3:93:CC:5D:06
        Signature Algorithm: sha256WithRSAEncryption
                Public-Key: (2048 bit)
```

| Поле | Значение и смысл |
|---|---|
| Subject | `CN=localhost` — кому выдан |
| Issuer | `CN=localhost` — совпадает с Subject: сертификат подписан собственным ключом |
| Validity | 365 дней (`notBefore` – `notAfter`) |
| Public key | RSA 2048 бит |
| SAN | `localhost`, `127.0.0.1` — имена, для которых он действителен |
| Signature | SHA-256 с RSA |

## 3–4. TLS-сервер и разбор цепочки

```
certs/server.crt: OK
Chain:
depth=0: CN = localhost (untrusted)
depth=1: CN = Study Intermediate CA (untrusted)
depth=2: CN = Study Root CA
```

| Уровень | Subject | Issuer | Ключ | Права |
|---|---|---|---|---|
| Leaf | localhost | Study Intermediate CA | RSA 2048 | `CA:FALSE`, `serverAuth` |
| Intermediate | Study Intermediate CA | Study Root CA | RSA 3072 | `CA:TRUE`, `pathlen:0` |
| Root | Study Root CA | он же | RSA 3072 | `CA:TRUE` |

Сервер отправляет leaf и intermediate. Root клиент должен иметь заранее в своём хранилище: корень, присланный сервером, доверия не даёт. Клиент проверяет каждую подпись, сроки, права УЦ и совпадение имени с SAN.

Защита сервера: TLS не ниже 1.2, заголовок HSTS, закрытые ключи доступны только владельцу и не хранятся в git. Отзыв сертификатов (CRL, OCSP) в учебном УЦ не реализован.

### Проверка

```
Сайт:      localhost:8443
Протокол:  TLSv1.3, TLS_AES_256_GCM_SHA384
Subject:   commonName=localhost
Issuer:    commonName=Study Intermediate CA
Действует: Dec 26 18:24:33 2026 GMT - Dec 26 18:24:33 2027 GMT (осталось 364 дн.)
SAN:       localhost, 127.0.0.1
Цепочка и имя проверены

--- без доверия к нашему корню ---
localhost: сертификат НЕ прошёл проверку: unable to get local issuer certificate
```

Полный вывод `s_client`: [reports/s_client.txt](reports/s_client.txt).
