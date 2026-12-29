#!/bin/bash
# 创建固定的本地代码签名身份，让 macOS 的 TCC 授权和标识符在版本更新后保持稳定。
# 只需要在本机执行一次；签名产物仍在本地构建，不应对外分发。
set -euo pipefail

IDENTITY="${T3_LOCAL_SIGN_IDENTITY:-T3 Code Local}"
KEYCHAIN="${T3_LOCAL_SIGN_KEYCHAIN:-$HOME/Library/Keychains/login.keychain-db}"

if security find-identity -p codesigning "$KEYCHAIN" 2>/dev/null | grep -Fq "\"$IDENTITY\""; then
  echo "已存在签名身份：${IDENTITY}，无需创建。"
  exit 0
fi

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

cat > "$TMP/openssl.cnf" <<EOF
[ req ]
distinguished_name = dn
prompt = no
x509_extensions = v3_ext
[ dn ]
CN = ${IDENTITY}
[ v3_ext ]
basicConstraints = critical,CA:false
keyUsage = critical,digitalSignature
extendedKeyUsage = critical,codeSigning
subjectKeyIdentifier = hash
EOF

echo "==> 生成自签名证书「${IDENTITY}」（有效期 10 年）"
openssl req -x509 -newkey rsa:2048 -sha256 -nodes -days 3650 \
  -keyout "$TMP/key.pem" -out "$TMP/cert.pem" -config "$TMP/openssl.cnf" 2>/dev/null

echo "==> 导出并导入登录钥匙串"
# 新版 OpenSSL 默认的 PKCS#12 加密 macOS 无法读取，优先用 legacy 格式。
if ! openssl pkcs12 -export -legacy -inkey "$TMP/key.pem" -in "$TMP/cert.pem" \
  -out "$TMP/identity.p12" -name "$IDENTITY" -passout pass:t3code 2>/dev/null; then
  openssl pkcs12 -export -inkey "$TMP/key.pem" -in "$TMP/cert.pem" \
    -out "$TMP/identity.p12" -name "$IDENTITY" -passout pass:t3code 2>/dev/null
fi

security import "$TMP/identity.p12" -k "$KEYCHAIN" -P t3code \
  -T /usr/bin/codesign -T /usr/bin/security -A >/dev/null

echo ""
echo "完成。签名身份「${IDENTITY}」已写入登录钥匙串。"
echo "注意：该证书是自签名、未受系统信任，仅用于本机固定签名；不适合对外分发。"
security find-identity -p codesigning "$KEYCHAIN" | grep -F "$IDENTITY" || true
