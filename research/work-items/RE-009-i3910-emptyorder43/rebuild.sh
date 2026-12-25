#!/usr/bin/env bash
# Compile and inspect only. No output executable is invoked.
set -euo pipefail
export LC_ALL=C RAYON_NUM_THREADS=1 CARGO_NET_OFFLINE=true
packet=$(cd "$(dirname "$0")" && pwd)
repo=$PWD
mkdir "$1"
work=$(cd "$1" && pwd)
cp "$packet/probe.rs" "$work/probe.rs"
cp research/work-items/RE-002-node115-elf-root-groups/groups.rs "$work/groups.rs"
cd "$work"
rustc +1.95.0 -vV
lld=$(rustc +1.95.0 --print sysroot)/lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld
"$lld" -flavor gnu --version
sha256sum probe.rs groups.rs
flags=(--edition=2024 -Coverflow-checks=true -Aunexpected_cfgs -O -Clto=thin
       -Ccodegen-units=16 -Cllvm-args=-threads=1 --crate-name=probe)
for mode in sibling swap absent late; do
    src=probe.rs
    params=(--cfg sibling)
    if [ "$mode" = swap ]; then params+=(--cfg swap); fi
    if [ "$mode" = absent ]; then params=(); fi
    if [ "$mode" = late ]; then
        sed 's/CheckpointRecord/Wrapper/g' probe.rs >late.rs
        src=late.rs
    fi
    for kind in a b; do
        dir="$mode-$kind"
        mkdir "$dir"
        opt=()
        if [ "$kind" = b ]; then opt+=(--cfg other); fi
        rustc +1.95.0 "${flags[@]}" "${params[@]}" "${opt[@]}" --emit=obj "$src" --out-dir "$dir"
        "$lld" -flavor gnu --threads=1 -shared -Bsymbolic "$dir"/*.o -o "$dir/probe.so"
        sha256sum "$dir/probe.so"
        if [ "$mode" = sibling ]; then
            mkdir "$dir/full"
            rustc +1.95.0 "${flags[@]}" "${params[@]}" "${opt[@]}" --cfg test \
                -Clink-arg=-Wl,--threads=1 --emit=link "$src" --out-dir "$dir/full"
            sha256sum "$dir/full/probe"
        fi
    done
done
cd "$repo"
python3 -B "$packet/compiler.py" "$work"
