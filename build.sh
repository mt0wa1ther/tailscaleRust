#!/usr/bin/env bash
# Сборка официальных пакетов YaJarvis под arm64 и armv7 (статический musl) и проверка SHA256SUMS.
# На обычной машине требуются: rustup с двумя musl-target, zig 0.15.2, cargo-zigbuild, python3, zip, sha256sum.
set -euo pipefail
cd "$(dirname "$0")"

MAIN="$(python3 -c 'import json; print(json.load(open("plugin.json", encoding="utf-8"))["main"])' 2>/dev/null || echo tailscale-rs)"

for target in aarch64-unknown-linux-musl armv7-unknown-linux-musleabihf; do
  if ! rustup target list --installed 2>/dev/null | grep -qx "$target"; then
    echo "Устанавливаю цель $target через rustup..."
    rustup target add "$target"
  fi
done

# Удаляем любые старые или дополнительные архивы, чтобы в SHA256SUMS попали только официальные два.
rm -f jarvis-plugin-*.zip SHA256SUMS

pack() {
  local target="$1" arch="$2"
  echo "=== Сборка $arch ($target) ==="
  if command -v cargo-zigbuild >/dev/null 2>&1; then
    cargo zigbuild --release --target "$target"
  else
    echo "cargo-zigbuild не найден — использую cargo build с системным настроенным линкером."
    cargo build --release --target "$target"
  fi
  rm -rf "dist/$arch"
  mkdir -p "dist/$arch"
  cp "target/$target/release/$MAIN" "dist/$arch/$MAIN"
  chmod 755 "dist/$arch/$MAIN"
  python3 - "$arch" <<'PY'
import json, sys
arch = sys.argv[1]
with open('plugin.json', encoding='utf-8') as f:
    m = json.load(f)
m['arch'] = arch
with open(f'dist/{arch}/plugin.json', 'w', encoding='utf-8') as f:
    json.dump(m, f, ensure_ascii=False, indent=2)
    f.write('\n')
PY
  chmod 644 "dist/$arch/plugin.json"
  touch -d '@1704067200' "dist/$arch/plugin.json" "dist/$arch/$MAIN"
  (cd "dist/$arch" && zip -q -X -r "../../jarvis-plugin-$arch.zip" plugin.json "$MAIN")
}

pack aarch64-unknown-linux-musl arm64
pack armv7-unknown-linux-musleabihf armv7

sha256sum jarvis-plugin-arm64.zip jarvis-plugin-armv7.zip > SHA256SUMS
sha256sum -c SHA256SUMS
python3 scripts/validate_packages.py .
echo "Готово: jarvis-plugin-arm64.zip, jarvis-plugin-armv7.zip и SHA256SUMS"
