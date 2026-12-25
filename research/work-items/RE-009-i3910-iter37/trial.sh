#!/usr/bin/env bash
# Preserve the earlier, multi-factor control. No change to the checked-in probe.
set -euo pipefail
p=research/work-items/RE-009-i3910-iter37
out=$(realpath -m "$1")
mkdir -p "$out"
sed -e 's|use std::sync::atomic::AtomicPtr;|// Ownership substitute. It does not model the alloy Bytes vtable.|' \
    -e 's|include!("bytes.rs");|type Bytes = Vec<u8>;|' \
    -e '/drop_in_place::<\[(ReadPrecompile/d' -e '/drop_in_place::<BTreeMap/d' \
    -e '/drop_in_place::<ReadPrecompileCalls/d' \
    -e '/drop_in_place::<rmp::Error>/{n;s/^$/    black_box(drop_in_place::<std::io::Error> as *const ());/;}' \
    "$p/iter.rs" > "$out/trial.rs"
sed -e 's|cp "$p/iter.rs"|cp "$out/trial.rs"|' -e '/^x=/d' -e '/bytes.rs/d' -e 's/sha256sum "$x" /sha256sum /' \
    "$p/build.sh" > "$out/build-trial.sh"
bash "$out/build-trial.sh" "$out"
