#!/usr/bin/env bash
set -euo pipefail
umask 077
cd "$1"
mkdir -p private/1 issued "$2"
openssl rand -hex 32 > private/1/test.pass
touch index
echo 01 > serial
cat > ca.cnf <<'CONF'
[ca]
default_ca=test
[test]
database=index
new_certs_dir=issued
serial=serial
certificate=ca.pem
private_key=ca.key
default_md=sha256
default_days=1
default_crl_days=1
policy=policy
x509_extensions=mail
[policy]
commonName=supplied
[mail]
subjectAltName=email:sender@example.test,email:second@example.test
crlDistributionPoints=URI:https://crl.example.test/status.crl
extendedKeyUsage=emailProtection
keyUsage=digitalSignature
basicConstraints=critical,CA:FALSE
CONF
openssl req -new -x509 -newkey rsa:2048 -nodes -days 2 -subj '/CN=Synthetic CA' \
  -addext 'basicConstraints=critical,CA:TRUE' -addext 'keyUsage=critical,keyCertSign,cRLSign' \
  -keyout ca.key -out ca.pem
openssl req -new -newkey rsa:2048 -nodes -subj '/CN=Synthetic' -keyout key -out csr
openssl ca -config ca.cnf -batch -notext -in csr -out cert
openssl req -new -newkey rsa:2048 -nodes -subj '/CN=Renewed' -keyout renewed.key -out renewed.csr
openssl ca -config ca.cnf -batch -notext -days 2 -in renewed.csr -out renewed.crt
openssl pkcs12 -export -inkey renewed.key -in renewed.crt -certfile ca.pem -out private/1/renewed.p12 -passout file:private/1/test.pass
openssl ca -config ca.cnf -gencrl -out valid.pem -crl_lastupdate "$(date -u -d '2 minutes ago' +%Y%m%d%H%M%SZ)"
openssl ca -config ca.cnf -gencrl -out expired.pem -crl_lastupdate 20200101000000Z -crl_nextupdate 20200102000000Z
openssl ca -config ca.cnf -gencrl -out future.pem -crl_lastupdate 20400101000000Z -crl_nextupdate 20400102000000Z
openssl crl -in valid.pem -outform der -out valid.der
cp valid.pem current.pem
openssl ca -config ca.cnf -revoke cert
openssl ca -config ca.cnf -gencrl -out revoked.pem
openssl pkcs12 -export -inkey key -in cert -certfile ca.pem -out private/1/test.p12 -passout file:private/1/test.pass
openssl req -new -newkey rsa:2048 -nodes -subj '/CN=smtp.example.test' -keyout server.key -out server.csr
printf '%s\n' 'basicConstraints=critical,CA:FALSE' 'subjectAltName=DNS:smtp.example.test' 'extendedKeyUsage=serverAuth' > server.cnf
openssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key -set_serial 101 -days 1 -extfile server.cnf -out server.crt
