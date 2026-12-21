#!/usr/bin/env bash
set -euo pipefail
umask 077
cd "$(dirname "$0")"
root=$(realpath "$1")
work=$(mktemp -d)
protection=$(mktemp -d)
trap 'rm -rf -- "$work" "$protection"' EXIT
export MIS_TEST_DIR="$protection"
bash pki.sh "$work" "$protection" 2>"$work/openssl.log"
disabled=proc_open,popen,exec,shell_exec,system,passthru,set_time_limit
export MIS_DISABLED="$disabled"
mkdir "$work/shared"
cp "$work"/{valid.pem,valid.der,revoked.pem,expired.pem,future.pem} "$work/shared"
cp -R "$work/private" "$work/shared"
MIS_SHARED=1 SSL_CERT_FILE="$work/ca.pem" php -d disable_functions="$disabled,curl_init" shared.php "$root" "$work/shared"
openssl smime -verify -CAfile "$work/ca.pem" -in "$work/shared/shared.eml" -out "$work/shared.mime"
MIS_SHARED=1 SSL_CERT_FILE="$work/ca.pem" php -d disable_functions="$disabled" automatic.php "$root" "$work/shared"
MIS_SHARED=1 php -d disable_functions="$disabled" untrusted.php "$root" "$work/shared"
php -d disable_functions="$disabled" large.php "$root" "$work"
php -d disable_functions="$disabled" reconnect.php "$root" "$work"
mkdir "$work/self" "$protection/self"
cp -R "$work"/{private,ca.pem,current.pem,valid.pem,revoked.pem} "$work/self"
MIS_TEST_DIR="$protection/self" php -d disable_functions="$disabled" selfsign.php "$root" "$work/self"
for name in personal company retained renewed; do
  openssl smime -verify -CAfile "$work/ca.pem" -in "$work/self/$name.eml" -out "$work/self/$name.mime" -signer "$work/self/$name.pem"
  expected="$work/cert"
  if [[ $name == renewed ]]; then
    expected="$work/renewed.crt"
  fi
  cmp <(openssl x509 -in "$expected" -outform DER) <(openssl x509 -in "$work/self/$name.pem" -outform DER)
done
mkdir "$work/smtp" "$protection/smtp"
cp -R "$work"/{private,ca.pem,current.pem} "$work/smtp"
MIS_TEST_DIR="$protection/smtp" php -d disable_functions="$disabled" smtp.php "$root" "$work/smtp"
mkdir "$work/routing" "$protection/routing"
cp -R "$work"/{private,ca.pem,current.pem} "$work/routing"
if [[ ${2:-} == --smtp ]]; then
  MIS_TEST_DIR="$protection/routing" python3 loopback.py "$root" "$work/routing" routing
  for name in preview alone; do
    openssl smime -verify -CAfile "$work/ca.pem" -in "$work/routing/$name.eml" -out "$work/routing/$name.mime"
  done
else
  MIS_TEST_DIR="$protection/routing" php -d disable_functions="$disabled" routing.php "$root" "$work/routing"
fi
php -d disable_functions="$disabled" tab.php "$root" "$work"
php -d disable_functions="$disabled" vault.php "$root" "$work"
php -d disable_functions="$disabled" regression.php "$root" "$work" module
if [[ ${2:-} == --smtp ]]; then
  python3 smtp_tls.py "$root" "$work"
  python3 loopback.py "$root" "$work"
  openssl smime -verify -CAfile "$work/ca.pem" -in "$work/wire.eml" -out "$work/wire.mime"
else
  php -d disable_functions="$disabled" scenarios.php "$root" "$work"
fi
python3 check.py "$work"
for name in signed plain managed; do
  openssl smime -verify -CAfile "$work/ca.pem" -in "$work/$name.eml" -out "$work/$name.mime"
done
