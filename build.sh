#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p dist

CXX_BIN="${CXX:-}"
if [ -z "$CXX_BIN" ]; then
  if [ -n "${ANDROID_NDK_HOME:-}" ]; then
    CXX_BIN="$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android24-clang++"
  else
    CXX_BIN="g++"
  fi
fi

EXTRA=()
case "$CXX_BIN" in
  *android*) EXTRA+=(-static-libstdc++) ;;
esac

"$CXX_BIN" -std=c++17 -O2 -Wall -Wextra -o dist/yun-loader \
  src/main.cpp src/http.cpp "${EXTRA[@]}"
echo "built: dist/yun-loader"
