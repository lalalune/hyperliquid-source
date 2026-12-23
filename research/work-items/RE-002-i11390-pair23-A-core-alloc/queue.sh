#!/usr/bin/env bash
set -euo pipefail
p=research/work-items
d=${1:?fresh directory}
mkdir -p "$d"
f=(--target=x86_64-unknown-linux-gnu -Copt-level=3 -Coverflow-checks=yes --out-dir="$d" --cap-lints allow -Ldependency="$d")
r=(--crate-type=rlib -Cembed-bitcode=yes -Ccodegen-units=3)
vendor=src/node115-risk-spot-keyed-refresh/vendor
sys=$vendor/tikv-jemalloc-sys-0.6.1+5.3.0-1-ge13ca993e8ccb9ba9847cc330696e02839f328f7
libc=src/net-utils/vendor/libc-0.2.191
for archive in tokio-1.53.1 pin-project-lite-0.2.19; do
    file=("${CARGO_HOME:-$HOME/.cargo}"/registry/cache/*/"$archive.crate")
    case "$archive" in
        tokio-*) sha=202caea871b69668250d242070849eb495be178ed697a3e98aebce5bc81a0bed ;;
        pin-*) sha=f120c8d5021b34abd2f2ffd7ee96687cbcd6c54a3e68d86b6169f4a5cd480ffe ;;
    esac
    echo "$sha  $file" | sha256sum -c -
    tar -xzf "$file" -C "$d"
done
rustc +1.95.0 "${f[@]}" "${r[@]}" --edition=2021 --crate-name=libc --cfg 'feature="std"' "$libc/src/lib.rs"
rustc +1.95.0 "${f[@]}" "${r[@]}" --edition=2018 --crate-name=tikv_jemalloc_sys --cfg prefixed --extern libc="$d/liblibc.rlib" "$sys/src/lib.rs"
rustc +1.95.0 "${f[@]}" "${r[@]}" --edition=2018 --crate-name=tikv_jemallocator --extern libc="$d/liblibc.rlib" --extern tikv_jemalloc_sys="$d/libtikv_jemalloc_sys.rlib" "$vendor/tikv-jemallocator-0.6.0/src/lib.rs"
rustc +1.95.0 "${f[@]}" "${r[@]}" --edition=2018 --crate-name=pin_project_lite "$d/pin-project-lite-0.2.19/src/lib.rs"
rustc +1.95.0 "${f[@]}" "${r[@]}" --edition=2021 --crate-name=tokio --cfg 'feature="sync"' --extern pin_project_lite="$d/libpin_project_lite.rlib" "$d/tokio-1.53.1/src/lib.rs"
common=("${f[@]}" --edition=2021 -Clto=thin --extern tokio="$d/libtokio.rlib")
rustc +1.95.0 "${common[@]}" --crate-type=rlib --crate-name=messages -Ccodegen-units=2 "$p/RE-008-node115-consensus-identity-batch-17/source/messages.rs"
rustc +1.95.0 "${common[@]}" --cfg server --extern messages="$d/libmessages.rlib" --extern tikv_jemallocator="$d/libtikv_jemallocator.rlib" -Crelocation-model=pie -Clinker=true -Ccodegen-units=1 -Cllvm-args=-import-instr-limit=500 --crate-name=channels -Csave-temps "$p/RE-001-node115-residual-stream-channels/channels.rs"
