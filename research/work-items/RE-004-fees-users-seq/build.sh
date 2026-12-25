#!/bin/bash
set -euo pipefail
p=$(dirname "$0")
d=work/fees-users-seq
row=work/fees-row-hex
mkdir -p "$d"
rustc +1.95.0 -Vv
python3 - "$row/row.rs" "$p/collection.rs" "$d/user.rs" <<'PY'
from pathlib import Path
import sys
base, extra, out = map(Path, sys.argv[1:])
code = base.read_text()
prefix, rest = code.split("fn main() {")
out.write_text(prefix + rest.split("\n}", 1)[1] + extra.read_text())
PY
vendor=src/node-runtime/vendor/rmp-serde-1.3.0
for run in a b plain; do
    out=$d/$run
    mkdir -p "$out"
    deps=$run
    if [ "$run" = plain ]; then
        deps=b
    else
        cargo +1.95.0 build -j2 --release --offline --locked -p indexmap \
            --manifest-path research/work-items/RE-001-node115-alt-indexmap-dupkey-visitors/harness/Cargo.toml \
            --target-dir "$d/maps-$run" >"$d/maps-$run.log" 2>&1
    fi
    libs=$row/libs-$deps/release/deps
    index=$d/maps-$deps/release/deps
    mkdir -p "$out/rmp-serde"
    cp -R "$vendor/src" "$vendor/README.md" "$out/rmp-serde/"
    if [ "$run" != plain ]; then
        sed -i 's/^    fn from(se:/    #[inline(always)] fn from(se:/' "$out/rmp-serde/src/encode.rs"
    fi
    args=(--edition 2021 -O -Coverflow-checks=yes -L "dependency=$libs" -Ccodegen-units=16)
    for dep in serde byteorder rmp; do
        files=("$libs/lib$dep-"*.rlib)
        test "${#files[@]}" = 1 && test -f "${files[0]}" || exit 1
        args+=(--extern "$dep=${files[0]}")
    done
    rustc +1.95.0 "${args[@]}" --crate-name rmp_serde --crate-type rlib -Cembed-bitcode=yes \
        --remap-path-prefix="$out/rmp-serde=/home/ubuntu/hl/code_Mainnet/z_vendor/rmp-serde" \
        --out-dir "$out" "$out/rmp-serde/src/lib.rs"
    for dep in serde_json chrono tikv_jemallocator hex_text; do
        files=("$libs/lib$dep-"*.rlib)
        test "${#files[@]}" = 1 && test -f "${files[0]}" || exit 1
        args+=(--extern "$dep=${files[0]}")
    done
    args+=(-L dependency="$index" --extern indexmap="$index/../libindexmap.rlib"
           --extern rmp_serde="$out/librmp_serde.rlib" --crate-name user -Csymbol-mangling-version=v0)
    rustc +1.95.0 "${args[@]}" -Clto=thin -Csave-temps -Cllvm-args=-inline-threshold=250 \
        -Cllvm-args=-inlinecold-threshold=120 -Cllvm-args=-unswitch-threshold=150 --out-dir "$out" "$d/user.rs"
    echo "$run"
    nm -SC "$out"/user.user.*.o | grep ' T .*collect_seq.*IndexMap.*FeeRow'
    if [ "$run" = b ]; then
        rustc +1.95.0 "${args[@]}" --test "$d/user.rs" -o "$d/tests"
        "$d/tests" --test-threads=1 tests:: collection:: | sed -e 's/; finished in .*//' -e '/^$/d'
    fi
done
