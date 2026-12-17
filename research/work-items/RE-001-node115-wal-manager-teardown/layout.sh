#!/usr/bin/env bash
# Extract the verified RocksDB source and compile the local ABI assertions.
set -euo pipefail
crate=${1:?pass librocksdb-sys-0.11.0+8.1.1.crate}
printf '%s  %s\n' d3386f101bcb4bd252d8e9d2fb41ec3b0862a15a62b478c355b2982efa469e3e "$crate" | sha256sum --check --status
d=$(mktemp -d work/wal-headers.XXXXXXXX)
tar -xf "$crate" -C "$d" --strip-components=1 librocksdb-sys-0.11.0+8.1.1/rocksdb
dir=$d/rocksdb
g++ --version | sed -n "1p"
flags=(-std=c++17 -fno-access-control -Wno-invalid-offsetof -DOS_LINUX
       -DROCKSDB_PLATFORM_POSIX -DROCKSDB_LIB_IO_POSIX -I "$dir" -I "$dir/include"
       -I "$dir/third-party/gtest-1.8.1/fused-src" -fsyntax-only "$(dirname "$0")/layout.cc")
g++ -DNDEBUG "${flags[@]}"
echo "release layout assertions passed"
if g++ -UNDEBUG "${flags[@]}" > "$d/control.log" 2>&1; then
    echo "unexpected layout agreement with assertions enabled" >&2
    exit 1
fi
grep -F 'offsetof(DBImpl, wal_manager_)' "$d/control.log"
grep -F 'sizeof(WalManager)' "$d/control.log"
grep -F 'offsetof(WalManager, io_tracer_.' "$d/control.log"
grep -F 'comparison reduces to' "$d/control.log"
