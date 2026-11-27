#!/bin/bash
# 构建 证书查看器.app（原生 SwiftUI，无需 Xcode 工程）
set -euo pipefail
cd "$(dirname "$0")"

APP="Build/证书查看器.app"
BINARY="CertViewer"

rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
cp App/Info.plist "$APP/Contents/Info.plist"

echo "编译中…"
swiftc -O \
  -target arm64-apple-macos13.0 \
  Sources/*.swift App/main.swift \
  -o "$APP/Contents/MacOS/$BINARY" \
  -framework AppKit -framework SwiftUI -framework UniformTypeIdentifiers

if [ -f App/AppIcon.icns ]; then
  cp App/AppIcon.icns "$APP/Contents/Resources/AppIcon.icns"
  /usr/libexec/PlistBuddy -c "Add :CFBundleIconFile string AppIcon" "$APP/Contents/Info.plist" >/dev/null 2>&1 || true
fi

echo "签名（ad-hoc）…"
codesign --force --sign - "$APP" >/dev/null 2>&1 || echo "  警告：ad-hoc 签名失败，仍可直接运行"

echo "构建完成：$(pwd)/$APP"
echo "试运行：open \"$APP\""
