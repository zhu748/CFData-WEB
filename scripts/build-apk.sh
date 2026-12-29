#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
GO_BIN="${GO_BIN:-$(command -v go || echo /usr/local/go/bin/go)}"
GRADLE_BIN="${GRADLE_BIN:-$(command -v gradle)}"
BUILD_TYPE="${BUILD_TYPE:-debug}"
VERSION_NAME="${ANDROID_VERSION_NAME:-legacy-v1-dev}"
VERSION_CODE="${ANDROID_VERSION_CODE:-1}"
OUT_DIR="${OUT_DIR:-$ROOT_DIR/release_assets}"
APK_NAME="${APK_NAME:-cfdata-android-arm64.apk}"
REFRESH_CA="${REFRESH_CA:-0}"

if [[ ! -x "$GO_BIN" ]]; then
  echo "ERROR: Go binary not found: $GO_BIN" >&2
  exit 1
fi
if [[ -z "${GRADLE_BIN:-}" || ! -x "$GRADLE_BIN" ]]; then
  echo "ERROR: Gradle binary not found: ${GRADLE_BIN:-<empty>}" >&2
  exit 1
fi
if [[ -z "${ANDROID_HOME:-}" && -z "${ANDROID_SDK_ROOT:-}" ]]; then
  echo "ERROR: ANDROID_HOME or ANDROID_SDK_ROOT must be set" >&2
  exit 1
fi

if [[ "$REFRESH_CA" == "1" ]]; then
  echo "[1/4] Downloading latest CA certificates..."
  curl -fsSL --retry 3 --connect-timeout 10 \
    https://curl.se/ca/cacert.pem \
    -o "$ROOT_DIR/combined_refactor/ca-certificates.crt"
else
  echo "[1/4] Using bundled combined_refactor/ca-certificates.crt (set REFRESH_CA=1 to update)"
fi

echo "[2/4] Cross-compiling Go backend for android/arm64..."
mkdir -p "$ROOT_DIR/app/src/main/jniLibs/arm64-v8a"
(
  cd "$ROOT_DIR/combined_refactor"
  CGO_ENABLED=0 GOOS=android GOARCH=arm64 "$GO_BIN" build -trimpath \
    -ldflags="-s -w -X main.appVersion=${VERSION_NAME}" \
    -o "$ROOT_DIR/app/src/main/jniLibs/arm64-v8a/libcfdata.so" .
)

echo "[3/4] Building Android APK (${BUILD_TYPE})..."
export ANDROID_VERSION_NAME="$VERSION_NAME"
export ANDROID_VERSION_CODE="$VERSION_CODE"

if [[ "$BUILD_TYPE" == "release" ]]; then
  rm -f "$ROOT_DIR/app/build/outputs/apk/release/app-release.apk" "$ROOT_DIR/app/build/outputs/apk/release/app-release-unsigned.apk"
  "$GRADLE_BIN" -p "$ROOT_DIR" assembleRelease --no-daemon
  RAW_APK="$ROOT_DIR/app/build/outputs/apk/release/app-release.apk"
  if [[ ! -f "$RAW_APK" ]]; then
    RAW_APK="$ROOT_DIR/app/build/outputs/apk/release/app-release-unsigned.apk"
  fi
elif [[ "$BUILD_TYPE" == "debug" ]]; then
  rm -f "$ROOT_DIR/app/build/outputs/apk/debug/app-debug.apk"
  "$GRADLE_BIN" -p "$ROOT_DIR" assembleDebug --no-daemon
  RAW_APK="$ROOT_DIR/app/build/outputs/apk/debug/app-debug.apk"
else
  echo "ERROR: Unsupported BUILD_TYPE=$BUILD_TYPE (expected debug or release)" >&2
  exit 1
fi

if [[ ! -f "$RAW_APK" ]]; then
  echo "ERROR: Built APK not found: $RAW_APK" >&2
  exit 1
fi

echo "[4/4] Verifying and exporting APK..."
APK_CONTENTS="$(unzip -l "$RAW_APK")"
if ! grep -q "lib/arm64-v8a/libcfdata.so" <<<"$APK_CONTENTS"; then
  echo "ERROR: lib/arm64-v8a/libcfdata.so missing from APK!" >&2
  exit 1
fi

SDK_ROOT="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}"
APKSIGNER="$(find "$SDK_ROOT/build-tools" -name apksigner 2>/dev/null | sort -V | tail -n 1 || true)"
if [[ -n "$APKSIGNER" && -x "$APKSIGNER" ]]; then
  if [[ "$BUILD_TYPE" == "debug" || -n "${ANDROID_KEYSTORE_FILE:-}" ]]; then
    "$APKSIGNER" verify "$RAW_APK"
  fi
fi

mkdir -p "$OUT_DIR"
cp "$RAW_APK" "$OUT_DIR/$APK_NAME"
(
  cd "$OUT_DIR"
  sha256sum "$APK_NAME" | awk '{print $1}' > "${APK_NAME}.sha256"
)

echo "Done: $OUT_DIR/$APK_NAME"
ls -lh "$OUT_DIR/$APK_NAME" "$OUT_DIR/${APK_NAME}.sha256"
