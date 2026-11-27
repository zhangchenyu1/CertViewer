#!/usr/bin/env bash
set -euo pipefail

image="$1"
expected_arch="$2"
sw_vers
actual_arch="$(uname -m)"
printf 'Host architecture: %s\n' "$actual_arch"
[[ "$actual_arch" == "$expected_arch" ]]
[[ -f "$image" ]]
shasum -a 256 "$image"
hdiutil verify "$image"

working_dir="$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/certviewer-install.XXXXXX")"
volume="$working_dir/volume"
app="$working_dir/CertViewer.app"
mounted=no
viewer_pid=
cleanup() {
  if [[ -n "$viewer_pid" ]]; then
    kill "$viewer_pid" 2>/dev/null || true
    wait "$viewer_pid" 2>/dev/null || true
  fi
  if [[ "$mounted" == yes ]]; then
    hdiutil detach "$volume" || return
  fi
  rm -rf -- "$working_dir"
}
trap cleanup EXIT

mkdir "$volume"
hdiutil attach -readonly -nobrowse -mountpoint "$volume" "$image"
mounted=yes
ditto "$volume/CertViewer.app" "$app"
hdiutil detach "$volume"
mounted=no
binary="$app/Contents/MacOS/certviewer"
lipo -verify_arch arm64 x86_64 "$binary"
codesign -dvv "$app" 2>&1 || true
if codesign --verify --deep --strict "$app"; then
  printf 'Code signature integrity: pass\n'
else
  printf 'Code signature integrity: failed or absent\n'
fi
if spctl --assess --type execute --verbose=2 "$app"; then
  printf 'Gatekeeper assessment: accepted\n'
else
  printf 'Gatekeeper assessment: rejected\n'
fi

cat > "$working_dir/check-window.swift" <<'SWIFT'
import CoreGraphics
import Foundation

let pid = Int(CommandLine.arguments[1])
let windows = CGWindowListCopyWindowInfo([.optionAll, .excludeDesktopElements], kCGNullWindowID)
    as? [[String: Any]] ?? []
let hasMainWindow = windows.contains { window in
    guard let owner = window[kCGWindowOwnerPID as String] as? Int,
          let layer = window[kCGWindowLayer as String] as? Int,
          let bounds = window[kCGWindowBounds as String] as? [String: Double] else { return false }
    return owner == pid && layer == 0 && (bounds["Width"] ?? 0) >= 700 && (bounds["Height"] ?? 0) >= 500
}
exit(hasMainWindow ? 0 : 1)
SWIFT
xcrun swiftc "$working_dir/check-window.swift" -o "$working_dir/check-window"

/usr/bin/arch "-$expected_arch" "$binary" > "$working_dir/app.log" 2>&1 &
viewer_pid=$!
for attempt in {1..45}; do
  if ! kill -0 "$viewer_pid" 2>/dev/null; then
    cat "$working_dir/app.log"
    printf 'The application exited before opening its window\n' >&2
    exit 1
  fi
  if "$working_dir/check-window" "$viewer_pid"; then
    printf 'Installed from DMG, launched as %s, and opened a main window\n' "$expected_arch"
    exit 0
  fi
  sleep 1
done
cat "$working_dir/app.log"
printf 'Timed out waiting for the main window\n' >&2
exit 1
