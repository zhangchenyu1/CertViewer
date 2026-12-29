#!/usr/bin/env bash
# 使用一次性测试 CA 为 abc 生成公开互操作样本，私钥在临时目录内销毁。
set -euo pipefail
umask 077
base=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$1"
out=$(cd "$1" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"
printf abc > original
cat > leaf.cnf <<'EOF'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=critical,timeStamping
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid
EOF
for kind in rsa sm2 gm; do
  key=rsa:2048
  digest=sha256
  if [[ "$kind" != rsa ]]; then
    key=SM2
    digest=sm3
  fi
  openssl req -new -x509 -newkey "$key" -nodes -subj "/CN=CertViewer Demo $kind Root" \
    -keyout ca.key -out ca.pem -days 3650 -"$digest" -addext basicConstraints=critical,CA:TRUE \
    -addext keyUsage=critical,keyCertSign,cRLSign -addext subjectKeyIdentifier=hash
  openssl req -new -newkey "$key" -nodes -subj "/CN=CertViewer Demo $kind TSA" \
    -keyout tsa.key -out tsa.csr -"$digest"
  openssl x509 -req -in tsa.csr -CA ca.pem -CAkey ca.key -set_serial 2 -days 365 \
    -extfile leaf.cnf -out tsa.pem -"$digest"
  cp ca.pem "$out/$kind-root.pem"
  printf 'F1BC3F530A35A0AF3443C3BEC1\n' > serial
  cat > tsa.cnf <<EOF
[tsa]
default_tsa = demo
[demo]
serial = serial
signer_cert = tsa.pem
signer_key = tsa.key
certs = ca.pem
signer_digest = $digest
default_policy = 1.2.3.4
other_policies = 1.2.3.5
digests = sha256,sha512,sm3
accuracy = secs:1
clock_precision_digits = 3
ordering = no
tsa_name = yes
ess_cert_id_chain = no
ess_cert_id_alg = sha256
EOF
  openssl ts -query -data original -"$digest" -cert -out "$out/$kind.tsq"
  if [[ "$kind" != rsa ]]; then
    openssl pkcs8 -topk8 -nocrypt -in tsa.key -outform DER -out tsa.pk8
    openssl x509 -in tsa.pem -outform DER -out tsa.der
    java -cp "$BC_CLASSPATH" "$base/SignTimestamp.java" "$out/$kind.tsq" "$out/$kind.tsr" "$kind"
    continue
  fi
  openssl ts -reply -config tsa.cnf -queryfile "$out/$kind.tsq" -out "$out/$kind.tsr"
  openssl ts -verify -in "$out/$kind.tsr" -queryfile "$out/$kind.tsq" -CAfile ca.pem
  python3 "$base/timestamp-pdf.py" "$out"
done
