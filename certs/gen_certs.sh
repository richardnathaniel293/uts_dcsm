#!/usr/bin/env bash
set -e
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")"

DAYS=365

openssl req -x509 -newkey rsa:2048 -nodes -days $DAYS \
  -keyout ca.key -out ca.crt -subj "/CN=SecureDFS Lab CA"

make_cert() {
  name=$1
  eku=$2
  san=$3
  openssl req -newkey rsa:2048 -nodes -keyout "$name.key" -out "$name.csr" -subj "/CN=$name"
  echo "basicConstraints=CA:FALSE" > "$name.ext"
  echo "keyUsage=digitalSignature,keyEncipherment" >> "$name.ext"
  echo "extendedKeyUsage=$eku" >> "$name.ext"
  if [ -n "$san" ]; then
    echo "subjectAltName=$san" >> "$name.ext"
  fi
  openssl x509 -req -in "$name.csr" -CA ca.crt -CAkey ca.key -CAcreateserial \
    -days $DAYS -out "$name.crt" -extfile "$name.ext"
  rm "$name.csr" "$name.ext"
}

# gateway.securedfs.local = nama SNI yang dipakai Traefik (IngressRouteTCP passthrough)
# clientAuth di gateway dan storage-primary dipakai untuk mTLS ke storage (bonus B-01)
make_cert gateway         serverAuth,clientAuth "DNS:gateway,DNS:gateway.securedfs.local,DNS:localhost,IP:127.0.0.1"
make_cert storage-primary serverAuth,clientAuth "DNS:storage-primary,DNS:localhost,IP:127.0.0.1"
make_cert storage-backup  serverAuth            "DNS:storage-backup,DNS:localhost,IP:127.0.0.1"

for user in alice bob charlie; do
  make_cert "$user" clientAuth
done

openssl req -x509 -newkey rsa:2048 -nodes -days $DAYS \
  -keyout rogue-ca.key -out rogue-ca.crt -subj "/CN=Rogue CA"
openssl req -newkey rsa:2048 -nodes -keyout mallory.key -out mallory.csr -subj "/CN=mallory"
openssl x509 -req -in mallory.csr -CA rogue-ca.crt -CAkey rogue-ca.key -CAcreateserial \
  -days $DAYS -out mallory.crt
rm mallory.csr