#!/usr/bin/env bash
# RE-002, Foundation #3906. Compile the licensed runtime and the independent
# adapters. Neither the linked driver nor the captured program is invoked.
set -euo pipefail
out=${1:?fresh directory below work/}
[[ $out == work/* && ! -e $out ]]
mkdir -p "$out"
base=research/work-items/RE-001-node115-foundation-blocking
alloc=research/work-items/RE-001-node115-foundation-occurrences
export CARGO_NET_OFFLINE=true
CARGO_TARGET_DIR="$PWD/$out/tokio" CARGO_PROFILE_RELEASE_CODEGEN_UNITS=64 \
    cargo +1.95.0 build --release --locked --offline -j2 --manifest-path "$base/Cargo.toml"
CARGO_TARGET_DIR="$PWD/$out/allocator" \
    cargo +1.95.0 build --release --locked --offline -j2 --manifest-path "$alloc/Cargo.toml"
d=$out/tokio/release/deps
j=$out/allocator/release/deps
# Repeat the original capture macro to keep scheduler setup out of the
# dispatch function. Preserve the pointer ABI in those codegen units too.
python3 -B - "$base/lib.rs" "$out" <<'PY'
from pathlib import Path
import sys
source, out = map(Path, sys.argv[1:])
text = source.read_text().replace('../../../src/', str(Path.cwd() / 'src') + '/')
glue = 'black_box(std::ptr::drop_in_place::<std::io::Error> as unsafe fn(*mut std::io::Error));'
start = text[:text.index('capture!(pack1,')]
start = start.replace('                black_box([*v[0]', '                '+glue+'\n                black_box([*v[0]')
assert start.count(glue) == 1
instances = '\n'.join(f'capture!(pack{i}, {7+i});' for i in range(1, 13))
retain = text[text.index('#[inline(never)]\npub fn retain()'):text.index('    black_box(pack1::more')]
pointers = '\n'.join(f'    black_box(pack{i}::more as fn(_, _) -> _);' for i in range(1, 13))
rust = start + '\n' + instances + '\n' + retain + pointers + '\n}\n'
# Keep the same pointer only in the top-level driver for the counterexample.
value = rust.replace('                '+glue+'\n', '')
value = value.replace('    black_box(pack1::more', '    '+glue+'\n    black_box(pack1::more')
for kind in ('address', 'value'):
    sub = out / kind
    sub.mkdir()
    (sub / 'probe.rs').write_text(rust if kind == 'address' else value)
PY
for kind in address value; do
    dir=$out/$kind
    flags=(--edition=2024 -C opt-level=3 -C codegen-units=3 -C overflow-checks=yes
           --out-dir "$dir" -L "dependency=$d")
    rustc +1.95.0 --crate-name blocking --crate-type rlib "${flags[@]}" \
        -C embed-bitcode=yes -C relocation-model=pic -C llvm-args=-inline-threshold=120 \
        --extern "tokio=$(echo "$d"/libtokio-*.rlib)" "$dir/probe.rs"
    rustc +1.95.0 --crate-name driver "${flags[@]}" -L "dependency=$j" -C save-temps -C lto=thin \
        --extern "tikv_jemallocator=$(echo "$j"/libtikv_jemallocator-*.rlib)" \
        --extern "blocking=$dir/libblocking.rlib" "$base-handoff/driver.rs"
done
