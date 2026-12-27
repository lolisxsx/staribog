#!/bin/sh
# Создаёт в certs/ самоподписанный сертификат и цепочку root -> intermediate -> leaf
set -eu
cd "$(dirname "$0")"
mkdir -p certs
cd certs
umask 077

# 1. Самоподписанный сертификат
openssl req -x509 -newkey rsa:2048 -nodes -days 365 -sha256 \
  -keyout self.key -out self.crt -subj "/CN=localhost" \
  -addext "subjectAltName=DNS:localhost,IP:127.0.0.1"

# 2. Корневой УЦ
openssl req -x509 -newkey rsa:3072 -nodes -days 3650 -sha256 \
  -keyout root.key -out root.crt -subj "/CN=Study Root CA" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign"

# 3. Промежуточный УЦ
openssl req -newkey rsa:3072 -nodes -keyout int.key -out int.csr -subj "/CN=Study Intermediate CA"
cat > int.ext <<E
basicConstraints=critical,CA:TRUE,pathlen:0
keyUsage=critical,keyCertSign,cRLSign
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid
E
openssl x509 -req -in int.csr -CA root.crt -CAkey root.key -CAcreateserial \
  -days 1825 -sha256 -extfile int.ext -out int.crt

# 4. Сертификат сервера
openssl req -newkey rsa:2048 -nodes -keyout server.key -out server.csr -subj "/CN=localhost"
cat > leaf.ext <<E
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=DNS:localhost,IP:127.0.0.1
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid
E
openssl x509 -req -in server.csr -CA int.crt -CAkey int.key -CAcreateserial \
  -days 365 -sha256 -extfile leaf.ext -out server.crt

cat server.crt int.crt > fullchain.pem
rm -f ./*.csr ./*.ext ./*.srl
echo "Готово: certs/"
