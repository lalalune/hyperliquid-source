#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
set -euo pipefail
p=research/work-items/RE-010-node115-i3919-step2-a
w=work/i3919-step2-a
mkdir -p "$w"
export TMPDIR="$PWD/$w" RUSTUP_AUTO_INSTALL=0 RUSTUP_NO_UPDATE_CHECK=1 CARGO_NET_OFFLINE=true
export CARGO_BUILD_JOBS=1 PYTHONDONTWRITEBYTECODE=1 LC_ALL=C
run=$(mktemp -d "$w/replay.XXXXXXXX")
cpu=$(python3 -B -c 'import os;print(sorted(os.sched_getaffinity(0))[-1])')
compiler=(taskset -c "$cpu" rustc +1.95.0 --target x86_64-unknown-linux-gnu -Copt-level=3 -Coverflow-checks=yes)
v=src/node115-risk-spot-keyed-refresh/vendor
libc=src/net-utils/vendor/libc-0.2.191/src/lib.rs
sys=("$v"/tikv-jemalloc-sys-0.6.1+5.3.0-1-ge13ca993e8ccb9ba9847cc330696e02839f328f7/src/lib.rs)
jem="$v"/tikv-jemallocator-0.6.0/src/lib.rs
echo 'RE-010 #3919 node115 i3919-step2-a'
echo "bash $p/replay.sh"
sha256sum artifacts/node/115/hl-node "$p/collector.rs" "$libc" "$sys" "$jem" research/work-items/RE-010-node115-key-string-chain-fold/harness/Cargo.lock
rustc +1.95.0 -vV
python3 -BV
python3 -B "$p/inventory.py"
compile_lib() {
    local name=$1 edition=$2 file=$3
    shift 3
    "${compiler[@]}" --crate-type=rlib --crate-name "$name" --edition "$edition" --cap-lints allow \
        -Clinker-plugin-lto -Ccodegen-units=16 -L "dependency=$out" --out-dir "$out" "$file" "$@"
}
for name in a b; do
    out="$run/$name"
    mkdir -p "$out/default" "$out/selected"
    compile_lib libc 2021 "$libc"
    features=(--cfg 'feature="default"' --cfg 'feature="background_threads_runtime_support"' --extern "libc=$out/liblibc.rlib")
    compile_lib tikv_jemalloc_sys 2018 "$sys" --cfg prefixed "${features[@]}"
    compile_lib tikv_jemallocator 2018 "$jem" "${features[@]}" --extern "tikv_jemalloc_sys=$out/libtikv_jemalloc_sys.rlib"
    args=(--edition=2021 --crate-name key_string_chain -L "dependency=$out" --extern "tikv_jemallocator=$out/libtikv_jemallocator.rlib"
          -Clto=thin -Ccodegen-units=16 --emit=obj --cfg object_build "$p/collector.rs")
    "${compiler[@]}" "${args[@]}" --out-dir "$out/default"
    "${compiler[@]}" "${args[@]}" -Cllvm-args=-inline-threshold=300 --out-dir "$out/selected"
    echo "$name default and threshold 300 compiled"
done
"${compiler[@]}" --edition=2021 -Ccodegen-units=1 "$p/collector.rs" -o "$run/model"
# A distinct source-side control. Floating equality alone misses the sign bit.
sed 's/0\.0_f64/-0.0_f64/' "$p/collector.rs" > "$run/negative.rs"
"${compiler[@]}" --edition=2021 -Ccodegen-units=1 "$run/negative.rs" -o "$run/negative"
python3 -B "$p/verify.py" "$run"
for file in records.json candidate.json raw.hex placed.hex; do
    cmp "$run/$file" "$p/$file"
done
echo "replayed two builds and verified retained records"
