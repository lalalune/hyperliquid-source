#!/usr/bin/env bash
# Adapt the two previous probes in scratch only. Compile three ownership shapes.
set -euo pipefail
out=$(cd "$1" && pwd)
items=$PWD/research/work-items
rustc=$(rustup which --toolchain 1.95.0 rustc)
for probe in slot-release slot-vector-release; do
    src=$items/RE-009-i3910-$probe
    for level in 2 3; do
        dst=$out/$probe-$level
        mkdir "$dst"
        cp "$src"/probe.rs "$dst/"
        for row in "$src"/row*.rs; do
            sed '/^pub struct Report/,/^#\[repr(u64)\]/c\
type Report = anyhow::Error;\
#[repr(u64)]' "$row" >"$dst/$(basename "$row")"
        done
        sed '/^use std::io/,$d' "$items/RE-009-node115-abci-root-node-drop/probe.rs" >"$dst/allocator.rs"
        (
          cd "$dst"
          echo "$probe driver opt-level=$level"
          "$rustc" --edition=2021 --crate-type=staticlib "-Copt-level=$level" -Coverflow-checks=yes \
              -Ccodegen-units=4 -Cllvm-args=-threads=1 -Clto=thin --target=x86_64-unknown-linux-gnu \
              --extern anyhow="$out/main/main/libanyhow.rlib" probe.rs -o libprobe.a
          sha256sum libprobe.a
          mapfile -t members < <(ar t libprobe.a | grep '^libprobe\.probe\..*\.rcgu\.o$')
          test "${#members[@]}" -gt 0
          ar x libprobe.a "${members[@]}"
        )
    done
done
here=$(cd "$(dirname "$0")" && pwd)
for units in 4 5 8; do
    dst=$out/ordinary-$units
    mkdir "$dst"
    cp "$out/slot-vector-release-3/allocator.rs" "$dst/"
    sed '/^#\[repr(C)\]/,$d' "$out/slot-vector-release-3/row.rs" >"$dst/row.rs"
    cp "$here/tuple.rs" "$dst/probe.rs"
    (
        cd "$dst"
        echo "tuple driver opt-level=3 units=$units"
        "$rustc" --edition=2021 --crate-type=staticlib -Copt-level=3 -Coverflow-checks=yes \
            "-Ccodegen-units=$units" -Cllvm-args=-inline-cold-callsite-threshold=60 \
            -Cllvm-args=-threads=1 -Clto=thin --target=x86_64-unknown-linux-gnu \
            --extern anyhow="../main/main/libanyhow.rlib" probe.rs -o libprobe.a
        sha256sum libprobe.a
        mapfile -t members < <(ar t libprobe.a | grep '^libprobe\.probe\..*\.rcgu\.o$')
        test "${#members[@]}" -gt 0
        ar x libprobe.a "${members[@]}"
    )
done
python3 -B "$here/slots.py" "$out" "$out/slots.json"
