#!/bin/bash
set -euo pipefail
p=$(dirname "$0")
d=work/fees-users-map
prev=work/fees-users-seq
mkdir -p "$d"
rustc +1.95.0 -Vv
python3 - "$p" "$d" <<'PY'
from pathlib import Path
import sys
p, d = map(Path, sys.argv[1:])
base = (p.parent/'RE-004-fees-user-row/user.rs').read_text()
head, tail = base.replace('path = "../RE-', 'path = "../../research/work-items/RE-').split('fn main() {')
collection = (p.parent/'RE-004-fees-users-seq/collection.rs').read_text()
assert collection.startswith('#[derive(Serialize)]\nstruct User(')
(d/'user.rs').write_text(head + tail.split('\n}', 1)[1] + (p/'key.rs').read_text()
                         + collection.replace('record::Address', 'Key'))
PY
for run in a b cold plain; do
    out=$d/$run
    mkdir -p "$out"
    deps=b
    if [ "$run" = a ]; then deps=a; fi
    vendor=$deps
    if [ "$run" = plain ]; then vendor=plain; fi
    libs=work/fees-row-hex/libs-$deps/release/deps
    index=$prev/maps-$deps/release/deps
    args=(--edition 2021 -O -Coverflow-checks=yes -L "dependency=$libs" -Ccodegen-units=16)
    for dep in serde serde_json chrono tikv_jemallocator hex_text; do
        files=("$libs/lib$dep-"*.rlib)
        test "${#files[@]}" = 1 && test -f "${files[0]}" || exit 1
        args+=(--extern "$dep=${files[0]}")
    done
    args+=(-L dependency="$index" --extern indexmap="$index/../libindexmap.rlib"
           --extern rmp_serde="$prev/$vendor/librmp_serde.rlib" --crate-name user -Csymbol-mangling-version=v0)
    threshold=45
    if [ "$run" = cold ]; then threshold=120; fi
    rustc +1.95.0 "${args[@]}" -Clto=thin -Csave-temps -Cllvm-args=-inline-threshold=250 \
        -Cllvm-args=-inlinecold-threshold=$threshold -Cllvm-args=-unswitch-threshold=150 \
        -Cllvm-args=-import-instr-limit=105 --out-dir "$out" "$d/user.rs"
    echo "$run"
    nm -SC "$out"/user.user.*.o | grep -E ' T .*collect_seq.*IndexMap.*FeeRow| T .*FeeRow as serde_core.*>::serialize::'
    if [ "$run" = b ]; then
        rustc +1.95.0 "${args[@]}" --test "$d/user.rs" -o "$d/tests"
        "$d/tests" --test-threads=1 tests:: collection:: | sed -e 's/; finished in .*//' -e '/^$/d'
    fi
done
