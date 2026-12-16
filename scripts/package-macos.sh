#!/usr/bin/env bash
set -euo pipefail

export PATH="/opt/homebrew/opt/rustup/bin:/opt/homebrew/bin:/usr/local/bin:$PATH"

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

VERSION="$(grep -m1 '^version = "' "$ROOT_DIR/Cargo.toml" | cut -d'"' -f2 || true)"
if [[ -z "$VERSION" ]]; then
  VERSION="0.8.2"
fi
ARCH="$(uname -m)"
if [[ "$ARCH" == "arm64" ]]; then
  ARCH_LABEL="arm64"
else
  ARCH_LABEL="x64"
fi

echo "==> [1/5] Building unified all-in-one ApusDesk release binary..."
cargo build --release -p zerotwo-controller-gui

RELEASE_ROOT="$ROOT_DIR/release"
STAGE_DIR="$RELEASE_ROOT/macos-$ARCH_LABEL"
DMG_STAGE="$RELEASE_ROOT/.dmg-stage"
ICONSET_DIR="$RELEASE_ROOT/.AppIcon.iconset"

rm -rf "$STAGE_DIR" "$DMG_STAGE" "$ICONSET_DIR"
mkdir -p "$STAGE_DIR" "$DMG_STAGE" "$ICONSET_DIR"

echo "==> [2/5] Generating Retina AppIcon.icns..."
SRC_ICON="$ROOT_DIR/apps/controller-gui/icons/icon-macos.png"
if [[ ! -f "$SRC_ICON" ]]; then
  SRC_ICON="$ROOT_DIR/apps/controller-gui/icons/icon.png"
fi
for size in 16 32 128 256 512; do
  sips -z "$size" "$size" "$SRC_ICON" --out "$ICONSET_DIR/icon_${size}x${size}.png" >/dev/null
  double=$((size * 2))
  sips -z "$double" "$double" "$SRC_ICON" --out "$ICONSET_DIR/icon_${size}x${size}@2x.png" >/dev/null
done
ICNS_PATH="$RELEASE_ROOT/.AppIcon.icns"
iconutil -c icns "$ICONSET_DIR" -o "$ICNS_PATH"
rm -rf "$ICONSET_DIR"

echo "==> [3/5] Assembling & signing single unified ApusDesk.app bundle..."
APP_DIR="$STAGE_DIR/ApusDesk.app"
mkdir -p "$APP_DIR/Contents/MacOS" "$APP_DIR/Contents/Resources"

cp "$ROOT_DIR/target/release/apusdesk-gui" "$APP_DIR/Contents/MacOS/ApusDesk"
chmod +x "$APP_DIR/Contents/MacOS/ApusDesk"
mv "$ICNS_PATH" "$APP_DIR/Contents/Resources/AppIcon.icns"

cat > "$APP_DIR/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleName</key>
  <string>ApusDesk</string>
  <key>CFBundleDisplayName</key>
  <string>ApusDesk</string>
  <key>CFBundleIdentifier</key>
  <string>dev.darling.apusdesk</string>
  <key>CFBundleVersion</key>
  <string>${VERSION}</string>
  <key>CFBundleShortVersionString</key>
  <string>${VERSION}</string>
  <key>CFBundlePackageType</key>
  <string>APPL</string>
  <key>CFBundleExecutable</key>
  <string>ApusDesk</string>
  <key>CFBundleIconFile</key>
  <string>AppIcon</string>
  <key>LSMinimumSystemVersion</key>
  <string>12.3</string>
  <key>NSHighResolutionCapable</key>
  <true/>
  <key>NSScreenCaptureUsageDescription</key>
  <string>ApusDesk 需要屏幕录制权限用于共享本机桌面及提供 AI MCP 视觉画面。</string>
  <key>NSLocalNetworkUsageDescription</key>
  <string>ApusDesk 需要本地网络权限用于局域网设备自动发现与低延迟 P2P QUIC 远控直连。</string>
</dict>
</plist>
EOF

xattr -cr "$APP_DIR"
codesign --force --deep --sign - "$APP_DIR"

echo "==> [4/5] Packaging macOS hot-update archive (.app.tar.gz)..."
TAR_OUT="$RELEASE_ROOT/ApusDesk-${VERSION}-macos-${ARCH_LABEL}.app.tar.gz"
rm -f "$TAR_OUT"
COPYFILE_DISABLE=1 tar -czf "$TAR_OUT" -C "$STAGE_DIR" ApusDesk.app

echo "==> [5/5] Packaging clean single-app DMG..."
cp -R "$APP_DIR" "$DMG_STAGE/ApusDesk.app"
ln -s /Applications "$DMG_STAGE/Applications"

DMG_OUT="$RELEASE_ROOT/ApusDesk-${VERSION}-macos-${ARCH_LABEL}.dmg"
rm -f "$DMG_OUT"

hdiutil create -volname "ApusDesk ${VERSION}" \
  -srcfolder "$DMG_STAGE" \
  -ov -format UDZO "$DMG_OUT" >/dev/null
rm -rf "$DMG_STAGE"

echo "==> macOS unified packaging complete:"
ls -lh "$DMG_OUT" "$TAR_OUT"
