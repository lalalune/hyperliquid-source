#!/usr/bin/env bash
# Use an existing Cargo archive, verified before extraction. No downloads.
set -euo pipefail
archive=${1:?pass the librocksdb-sys-0.11.0+8.1.1.crate path}
out=${2:?pass a fresh work/ directory}
[[ $out == work/* && ! -e $out ]]
echo "d3386f101bcb4bd252d8e9d2fb41ec3b0862a15a62b478c355b2982efa469e3e  $archive" | sha256sum --check --status
mkdir -p "$out"
tar -xzf "$archive" -C "$out" --strip-components=1 librocksdb-sys-0.11.0+8.1.1/rocksdb
r="$out/rocksdb"
g++ -std=c++17 -O3 -DNDEBUG -DROCKSDB_PLATFORM_POSIX -DROCKSDB_LIB_IO_POSIX \
    -DOS_LINUX -ffunction-sections -fdata-sections -fcf-protection=full \
    -Wl,--gc-sections -I"$r" -I"$r/include" "$r/util/string_util.cc" \
    "$r/file/filename.cc" "$(dirname "$0")/probe.cc" -o "$out/probe"
"$out/probe" > "$out/twobytes.bin" 2> "$out/filenames.log"
sha256sum "$out/twobytes.bin" "$out/filenames.log"
nm -S "$out/probe" | grep -E ' T _ZN7rocksdb(20ConsumeDecimalNumber|13ParseFileName)'
