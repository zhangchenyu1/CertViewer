#!/usr/bin/env bash
set -euo pipefail

image="$1"
cat /etc/os-release
[[ "$(uname -m)" == x86_64 ]]
[[ -f "$image" ]]
sha256sum "$image"
working_dir="$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/certviewer-install.XXXXXX")"
trap 'rm -rf -- "$working_dir"' EXIT

app="$working_dir/CertViewer.AppImage"
cp "$image" "$app"
chmod +x "$app"
log="$working_dir/app.log"

launch() {
  local mode="$1"
  xvfb-run -a bash -euo pipefail -c '
    app="$1"
    log="$2"
    mode="$3"
    if [[ "$mode" == extract ]]; then
      "$app" --appimage-extract-and-run > "$log" 2>&1 &
    else
      "$app" > "$log" 2>&1 &
    fi
    viewer_pid=$!
    trap "kill $viewer_pid 2>/dev/null || true; wait $viewer_pid 2>/dev/null || true" EXIT
    for attempt in {1..45}; do
      if ! kill -0 "$viewer_pid" 2>/dev/null; then
        exit 1
      fi
      windows=$(xwininfo -root -tree)
      if [[ "$windows" == *CertViewer* ]]; then
        printf "AppImage opened a main window using %s mode\n" "$mode"
        exit 0
      fi
      sleep 1
    done
    exit 1
  ' bash "$app" "$log" "$mode"
}

if launch direct; then
  exit 0
fi
cat "$log" >&2
if ! grep -Eqi 'fuse:|FUSE to run|libfuse\.so|cannot mount appimage|failed to open /dev/fuse' "$log"; then
  exit 1
fi
printf 'FUSE unavailable on this runner, trying the AppImage extract-and-run mode\n'
if ! launch extract; then
  cat "$log" >&2
  exit 1
fi
