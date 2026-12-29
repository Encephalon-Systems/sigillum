#!/bin/sh
# Sigillum's TLS client against OpenSSL's s_server on this machine: each
# cipher suite and key kind must connect, and each refusal must refuse.
# Needs openssl and Python's cryptography; run from the top folder after
#   gprbuild -P examples/examples.gpr
set -u
Lab=$(mktemp -d)
Get=$(pwd)/bin/tls_get
Port=${PORT:-8443}
python3 tools/lab_certs.py "$Lab" || exit 1
cd "$Lab" || exit 1
Failed=0

trial() {   # expected-last-line-start, key kind, then s_server options
   Expect=$1; Kind=$2; shift 2
   openssl s_server -accept "$Port" -cert "$Kind.pem" -key "$Kind.key" -www -quiet "$@" > /dev/null 2>&1 &
   Server=$!
   sleep 0.7
   Said=$(timeout 20 "$Get" localhost "$Port" / "${Roots:-root.pem}" 2>&1 | tail -1)
   kill "$Server" 2>/dev/null; wait "$Server" 2>/dev/null
   case "$Said" in
      "$Expect"*) echo "ok      $Kind $*: $Said" ;;
      *) echo "FAILED  $Kind $*: $Said (wanted $Expect)"; Failed=$((Failed + 1)) ;;
   esac
}

trial "state CLOSED, problem NONE" ec   -tls1_3 -ciphersuites TLS_CHACHA20_POLY1305_SHA256
trial "state CLOSED, problem NONE" ec   -tls1_3 -ciphersuites TLS_AES_128_GCM_SHA256
trial "state CLOSED, problem NONE" rsa  -tls1_3 -ciphersuites TLS_AES_256_GCM_SHA384
trial "state CLOSED, problem NONE" p384 -tls1_3
trial "state FAILED, problem ALERT, alert 70" ec -tls1_2               # TLS 1.2 only
trial "state FAILED, problem ALERT, alert 40" ec -tls1_3 -groups P-256 # no X25519
Roots=/etc/ssl/certs/ca-certificates.crt trial "state FAILED, problem UNTRUSTED" ec -tls1_3

cd / && rm -rf "$Lab"
echo "tls lab: $Failed failed"
[ "$Failed" -eq 0 ]
