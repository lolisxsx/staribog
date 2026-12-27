#!/usr/bin/env python3
"""Проверка цепочки, имени и срока сертификата сайта.

python3 audit.py example.com
python3 audit.py localhost 8443 certs/root.crt
"""
import socket
import ssl
import sys
import time


def name(field):
    return ", ".join(f"{k}={v}" for rdn in field for k, v in rdn)


def audit(host, port=443, cafile=None):
    context = ssl.create_default_context(cafile=cafile)   # проверка включена
    try:
        with socket.create_connection((host, port), timeout=10) as raw:
            with context.wrap_socket(raw, server_hostname=host) as tls:
                cert = tls.getpeercert()
                version, cipher = tls.version(), tls.cipher()[0]
    except ssl.SSLCertVerificationError as exc:
        print(f"{host}: сертификат НЕ прошёл проверку: {exc.verify_message}")
        return 1
    except OSError as exc:
        print(f"{host}: не удалось подключиться: {exc}")
        return 2
    days = int((ssl.cert_time_to_seconds(cert["notAfter"]) - time.time()) // 86400)
    print(f"Сайт:      {host}:{port}")
    print(f"Протокол:  {version}, {cipher}")
    print(f"Subject:   {name(cert['subject'])}")
    print(f"Issuer:    {name(cert['issuer'])}")
    print(f"Действует: {cert['notBefore']} - {cert['notAfter']} (осталось {days} дн.)")
    print("SAN:      ", ", ".join(v for _, v in cert.get("subjectAltName", ())))
    print("Цепочка и имя проверены" + ("; срок скоро истекает!" if days < 14 else ""))
    return 0


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    sys.exit(audit(sys.argv[1], int(sys.argv[2]) if len(sys.argv) > 2 else 443,
                   sys.argv[3] if len(sys.argv) > 3 else None))
