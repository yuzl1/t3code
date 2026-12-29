#!/bin/bash
# 用固定的本地自签名身份重签 macOS DMG 中的应用，并重建 DMG、ZIP 和更新清单。
set -euo pipefail

DMG_IN="${1:?用法: $0 <input.dmg> [output-dir]}"
if [[ ! -f "$DMG_IN" ]]; then
  echo "未找到输入 DMG：${DMG_IN}" >&2
  exit 1
fi

IDENTITY="${T3_LOCAL_SIGN_IDENTITY:-T3 Code Local}"
KEYCHAIN="${T3_LOCAL_SIGN_KEYCHAIN:-$HOME/Library/Keychains/login.keychain-db}"
if ! security find-identity -p codesigning "$KEYCHAIN" 2>/dev/null | grep -Fq "\"$IDENTITY\""; then
  echo "未找到固定签名身份「${IDENTITY}」；请先执行 scripts/create-local-signing-identity.sh。" >&2
  exit 1
fi

INPUT_DIR="$(cd "$(dirname "$DMG_IN")" && pwd)"
DMG_IN="${INPUT_DIR}/$(basename "$DMG_IN")"
OUT_DIR="${2:-${INPUT_DIR}/local-signed}"
BASE="$(basename "$DMG_IN" .dmg)"
mkdir -p "$OUT_DIR"
OUT_DIR="$(cd "$OUT_DIR" && pwd)"

TMP="$(mktemp -d)"
MNT="$TMP/mnt"
STAGE="$TMP/dmg-root"
ATTACHED=0
cleanup() {
  if [[ "$ATTACHED" == 1 ]]; then
    hdiutil detach "$MNT" -quiet || true
  fi
  rm -rf "$TMP"
}
trap cleanup EXIT

mkdir -p "$MNT" "$STAGE"
echo "==> 挂载原始 DMG"
hdiutil attach -nobrowse -readonly -mountpoint "$MNT" "$DMG_IN" >/dev/null
ATTACHED=1

VOLNAME="$(diskutil info -plist "$MNT" | plutil -extract VolumeName raw -)"
APP_SRC="$(find "$MNT" -maxdepth 2 -type d -name '*.app' | head -1)"
if [[ -z "$APP_SRC" ]]; then
  echo "DMG 中未找到 .app：" >&2
  exit 1
fi
APP_NAME="$(basename "$APP_SRC")"
ditto "$MNT/" "$STAGE/"
hdiutil detach "$MNT" -quiet
ATTACHED=0

APP="$STAGE/$APP_NAME"
APP_VERSION="$(plutil -extract CFBundleShortVersionString raw "$APP/Contents/Info.plist")"

echo "==> 使用固定身份签名：${IDENTITY}"
codesign --force --deep --sign "$IDENTITY" --timestamp=none "$APP"
codesign --verify --deep --strict --verbose=2 "$APP"
REQUIREMENT="$(codesign -d -r - "$APP" 2>&1)"
if ! grep -Fq 'certificate leaf = H' <<< "$REQUIREMENT"; then
  echo "签名后的指定要求不是稳定的证书身份：" >&2
  echo "$REQUIREMENT" >&2
  exit 1
fi
echo "$REQUIREMENT"

echo "==> 重建 DMG 与 ZIP"
TMP_DMG="$TMP/${BASE}.dmg"
TMP_ZIP="$TMP/${BASE}.zip"
hdiutil create -quiet -volname "$VOLNAME" -srcfolder "$STAGE" \
  -ov -format UDZO -fs HFS+ "$TMP_DMG"
ditto -c -k --sequesterRsrc --keepParent "$APP" "$TMP_ZIP"

OUT_DMG="$OUT_DIR/${BASE}.dmg"
OUT_ZIP="$OUT_DIR/${BASE}.zip"
mv -f "$TMP_DMG" "$OUT_DMG"
mv -f "$TMP_ZIP" "$OUT_ZIP"
rm -f "$OUT_DIR/${BASE}.dmg.blockmap" "$OUT_DIR/${BASE}.zip.blockmap"

echo "==> 写入 SHA256SUMS 与 latest-mac.yml"
(
  cd "$OUT_DIR"
  shasum -a 256 "$(basename "$OUT_DMG")" "$(basename "$OUT_ZIP")" > SHA256SUMS
)

node - "$OUT_DMG" "$OUT_ZIP" "$APP_VERSION" "$OUT_DIR" <<'NODE'
const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");

const [dmgFile, zipFile, version, outDir] = process.argv.slice(2);
const sha512 = (file) =>
  new Promise((resolve, reject) => {
    const hash = crypto.createHash("sha512");
    fs.createReadStream(file)
      .on("error", reject)
      .on("data", (chunk) => hash.update(chunk))
      .on("end", () => resolve(hash.digest("base64")));
  });

(async () => {
  const dmgs = path.basename(dmgFile);
  const zips = path.basename(zipFile);
  const dmgSha = await sha512(dmgFile);
  const zipSha = await sha512(zipFile);
  const lines = [
    `version: ${version}`,
    "files:",
    `  - url: ${zips}`,
    `    sha512: ${zipSha}`,
    `    size: ${fs.statSync(zipFile).size}`,
    `  - url: ${dmgs}`,
    `    sha512: ${dmgSha}`,
    `    size: ${fs.statSync(dmgFile).size}`,
    `path: ${zips}`,
    `sha512: ${zipSha}`,
    `releaseDate: '${new Date().toISOString()}'`,
    "",
  ];
  fs.writeFileSync(path.join(outDir, "latest-mac.yml"), lines.join("\n"));
})();
NODE

echo ""
echo "完成："
echo "  DMG: ${OUT_DMG}"
echo "  ZIP: ${OUT_ZIP}"
echo "  清单: ${OUT_DIR}/latest-mac.yml"
cat "$OUT_DIR/SHA256SUMS"
