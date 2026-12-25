#!/usr/bin/env bash
set -eu
p=research/work-items/RE-010-node115-i3917-step2-b
w=work/i3917-step2-b
h=research/work-items/RE-011-i3917-bridge-fde-wave7/bridge_w7_harness
a=research/work-items/RE-010-i3917-bridge-rebuild-word-collector/allocator.rs
mkdir -p "$w"
export TMPDIR="$PWD/$w" CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1
# Keep multiple Rust codegen units, restrict even LLVM workers to a single CPU.
cpu=$(python3 -B -c 'import os;print(min(os.sched_getaffinity(0)))')
rust=(taskset -c "$cpu" rustc +1.95.0)
run=$(mktemp -d "$w/rebuild.XXXXXXXX")
# Only the private mktemp directory made above is disposable.
trap 'python3 -B -c "import shutil, sys; shutil.rmtree(sys.argv[1])" "$run"' EXIT
for pass in a b; do
    d="$run/$pass"
    mkdir -p "$d"
    for mode in old typed; do
        mkdir -p "$d/$mode"
    done
    lib=(--crate-type=rlib -Copt-level=3 -Cembed-bitcode=yes -Coverflow-checks=on)
    "${rust[@]}" --edition=2021 "${lib[@]}" --crate-name=tikv_jemallocator "$a" -o "$d/libtikv_jemallocator.rlib"
    "${rust[@]}" --edition=2024 "${lib[@]}" --crate-name=base_stub "$h/base_stub/src/lib.rs" -o "$d/libbase_stub.rlib"
    src="$h/main_stub/src/bin/w7_split.rs"
    python3 -B - "$src" "$p/rounds.rs" "$d/probe.rs" <<'PY'
from pathlib import Path
import sys
src, fields, dest = map(Path, sys.argv[1:])
s = src.read_text()
for old, new in [
    ('type FieldA = (Option<Box<u64>>, Option<Box<u64>>, u64, u64);', fields.read_text()),
    ('use tikv_jemallocator::Jemalloc;', '#[cfg(not(test))]\nuse tikv_jemallocator::Jemalloc;'),
    ('#[global_allocator]', '#[cfg(not(test))]\n#[global_allocator]'),
]:
    if s.count(old) != 1:
        raise ValueError(old)
    s = s.replace(old, new)
dest.write_text(s)
PY
    for mode in old typed; do
        if [[ $mode == typed ]]; then src="$d/probe.rs"; fi
        "${rust[@]}" --edition=2024 --crate-name=w7_split --crate-type=bin -Copt-level=3 \
            --emit=obj -Clto=thin -Ccodegen-units=16 -Coverflow-checks=on \
            -Cllvm-args=-inlinehint-threshold=500 --extern base_stub="$d/libbase_stub.rlib" \
            --extern tikv_jemallocator="$d/libtikv_jemallocator.rlib" "$src" --out-dir "$d/$mode"
        ld -shared -o "$d/$mode.so" "$d/$mode"/*.o
    done
    "${rust[@]}" --edition=2024 --test "$d/probe.rs" --extern base_stub="$d/libbase_stub.rlib" -o "$d/test"
    "$d/test" --test-threads=1
done
python3 -B "$p/verify.py" "$run" "$@"
