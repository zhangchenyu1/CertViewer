#!/bin/bash
# 在临时目录生成演示密钥，只复制公开证书、证书包和 CRL。
set -euo pipefail
umask 077
sample_dir="$(cd "$(dirname "$0")" && pwd)"
output_dir="${1:-$sample_dir}"
mkdir -p "$output_dir"
output_dir="$(cd "$output_dir" && pwd)"
working_dir="$(mktemp -d "${TMPDIR:-/tmp}/certviewer-samples.XXXXXX")"
trap 'rm -rf -- "$working_dir"' EXIT
cd "$working_dir"
cp "$sample_dir/openssl.cnf" .
mkdir -p demoCA/certs demoCA/newcerts demoCA/private demoCA/crl
: > demoCA/index.txt
echo 1000 > demoCA/serial
echo 1000 > demoCA/crlnumber
touch demoCA/index.txt.attr

# ---------- 1. SM2 自签证书（DN 顺序完全符合 0034 第 5.4 条） ----------
openssl ecparam -genkey -name SM2 -out sm2.key 2>/dev/null
openssl req -new -x509 -sm3 -utf8 -key sm2.key -out sm2-selfsigned.pem -days 3650 \
  -subj "/CN=张三/OU=测试部/O=国密测试中心/C=CN" \
  -addext "basicConstraints=critical,CA:FALSE" \
  -addext "keyUsage=critical,digitalSignature,nonRepudiation" \
  -addext "subjectKeyIdentifier=hash" 2>/dev/null

# ---------- 2. SM2 CA ----------
openssl ecparam -genkey -name SM2 -out demoCA/private/ca.key 2>/dev/null
openssl req -new -x509 -sm3 -utf8 -key demoCA/private/ca.key -out ca.pem -days 3650 \
  -subj "/CN=Demo Root CA/O=国密演示认证中心/C=CN" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -addext "subjectKeyIdentifier=hash" 2>/dev/null

# ---------- 3. 用户双证书（DN 顺序符合 0034） ----------
openssl ecparam -genkey -name SM2 -out user.key 2>/dev/null
openssl req -new -sm3 -utf8 -key user.key -out user.csr \
  -subj "/CN=李四/OU=用户部/O=国密演示认证中心/emailAddress=lisi@example.cn/C=CN" 2>/dev/null
openssl ca -batch -preserveDN -config openssl.cnf -extensions v3_sign -in user.csr -out user-sign.pem 2>/dev/null

openssl ecparam -genkey -name SM2 -out enc.key 2>/dev/null
openssl req -new -sm3 -utf8 -key enc.key -out enc.csr \
  -subj "/CN=李四/OU=用户部/O=国密演示认证中心/emailAddress=lisi@example.cn/C=CN" 2>/dev/null
openssl ca -batch -preserveDN -config openssl.cnf -extensions v3_enc -in enc.csr -out user-enc.pem 2>/dev/null

# ---------- 4. DN 顺序不合规的样例（C 在最前、CN 不在最前、OU 在 O 之后） ----------
openssl ecparam -genkey -name SM2 -out bad.key 2>/dev/null
openssl req -new -sm3 -utf8 -key bad.key -out bad.csr \
  -subj "/C=CN/O=国密演示认证中心/OU=用户部/CN=王五" 2>/dev/null
openssl ca -batch -preserveDN -config openssl.cnf -extensions v3_sign -in bad.csr -out user-sign-baddn.pem 2>/dev/null

# ---------- 5. 吊销 + CRL ----------
openssl ca -batch -config openssl.cnf -revoke user-enc.pem -crl_reason cessationOfOperation 2>/dev/null
openssl ca -batch -config openssl.cnf -gencrl -out demo.crl 2>/dev/null

# ---------- 6. PKCS#7 证书包 ----------
openssl crl2pkcs7 -nocrl -certfile user-sign.pem -certfile user-enc.pem -certfile ca.pem -out chain.p7b 2>/dev/null


# 补充两个自签样本，验证通用 RSA 和 ECDSA 的解析。
openssl req -new -x509 -newkey rsa:2048 -nodes -sha256 -days 3650 \
  -subj "/CN=CertViewer RSA Test CA/O=CertViewer Test" \
  -keyout rsa-test.key -out rsa-test.pem 2>/dev/null
openssl req -new -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -sha256 -days 3650 \
  -subj "/CN=CertViewer ECDSA Test CA/O=CertViewer Test" \
  -keyout ecdsa-test.key -out ecdsa-test.pem 2>/dev/null

for file in ca.pem sm2-selfsigned.pem user-sign.pem user-enc.pem user-sign-baddn.pem demo.crl chain.p7b rsa-test.pem ecdsa-test.pem; do
  case "$file" in
    *.pem) sed 's/[[:blank:]]*$//' "$file" > "$output_dir/$file" ;;
    *) cp "$file" "$output_dir/" ;;
  esac
done
printf '公开样本已生成：%s\n' "$output_dir"
