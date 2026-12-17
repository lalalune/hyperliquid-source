#!/usr/bin/env bash
# Compile only the public header layout assertions for the selected ABI.
set -euo pipefail
pkg=${1:?librocksdb-sys-0.11.0+8.1.1.crate}
d=${2:?a fresh work directory}
[[ $d == work/* && ! -e $d ]]
echo "d3386f101bcb4bd252d8e9d2fb41ec3b0862a15a62b478c355b2982efa469e3e  $pkg" | sha256sum --check --status
mkdir -p "$d"
tar -xzf "$pkg" -C "$d" --strip-components=1 librocksdb-sys-0.11.0+8.1.1/rocksdb
r="$d/rocksdb"
check_layout() {
    g++ -std=c++17 -fno-access-control -Wno-invalid-offsetof -DOS_LINUX \
        -DROCKSDB_PLATFORM_POSIX -DROCKSDB_LIB_IO_POSIX -I"$r" -I"$r/include" \
        -I"$r/third-party/gtest-1.8.1/fused-src" -fsyntax-only "$@" "$(dirname "$0")/layout.cc"
}
check_layout -DNDEBUG
echo "release offsets verified"
if check_layout -UNDEBUG > "$d/debug.log" 2>&1; then
    echo "unexpected matching debug layout" >&2
    exit 1
fi
grep 'static assertion failed' "$d/debug.log"
