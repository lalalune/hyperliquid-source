#!/usr/bin/env bash
set -euo pipefail
p=research/work-items/RE-009-node115-i3923-pair-b
w=work/i3923-pair-b
mkdir -p "$w"
export TMPDIR="$PWD/$w" LC_ALL=C
echo 'RE-009 #3923 pair b | abci | Linux x86-64 #115'
echo 'bash research/work-items/RE-009-node115-i3923-pair-b/run.sh'
sha256sum artifacts/node/115/hl-node "$p/ctr.rs"
rustc +1.95.0 -vV
python3 -V
rustfmt +1.95.0 --edition 2024 --check "$p/ctr.rs"
flags=(--edition=2024 -O -Coverflow-checks=true -Clto=thin -Ccodegen-units=3
       -Cllvm-args=-threads=1 -Csave-temps -Clink-arg=-Wl,--emit-relocs,--no-relax)
echo "rustc +1.95.0 ${flags[*]} --out-dir DIR [--cfg reversed] $p/ctr.rs"
out=$(mktemp -d "$TMPDIR/replay.XXXXXX")
for mode in first second reversed; do
    cfg=()
    if [[ $mode == reversed ]]; then cfg=(--cfg reversed); fi
    mkdir "$out/$mode"
    rustc +1.95.0 "${flags[@]}" --out-dir "$out/$mode" "${cfg[@]}" "$p/ctr.rs"
done
cmp "$out/first/ctr" "$out/second/ctr"
for obj in "$out"/first/ctr.ctr.*.rcgu.o; do
    cmp "$obj" "$out/second/${obj##*/}"
done
echo 'Two fresh PIEs and post-LTO crate objects identical'
python3 -B "$p/verify.py" "$out" > "$w/replay.json"
cmp "$w/replay.json" "$p/records.json"
echo 'records.json replay identical'
