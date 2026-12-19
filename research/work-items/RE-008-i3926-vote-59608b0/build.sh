#!/usr/bin/env bash
set -eu
packet=$(dirname "$0")
src=research/work-items/RE-008-node115-consensus-identity-batch-23/source
for kind in probe wrap default; do
    d=$1/$kind
    mkdir -p "$d"
    # Same field offsets, different order of construction.
    sed '/^pub struct Vote {/,/^}/ {
        /pub address: Address,/d
        /pub struct Vote {/a\    pub address: Address,
    }' "$src/rules.rs" > "$d/rules.rs"
    sed '/^fn main() {/a\    black_box(make_vote as fn(\&Address, \&Block) -> Vote);' "$src/node.rs" > "$d/node.rs"
    if [[ $kind == wrap ]]; then
        sed 's/saturating_add/wrapping_add/' "$packet/vote.rs" >> "$d/node.rs"
    else
        cat "$packet/vote.rs" >> "$d/node.rs"
    fi
    (
        cd "$d"
        mkdir out
        args=(rustc +1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=yes -Clto=thin --out-dir=out)
        "${args[@]}" -Ccodegen-units=1 --crate-type=rlib rules.rs
        if [[ $kind != default ]]; then args+=(-Cllvm-args=-disable-cgp); fi
        "${args[@]}" -Csave-temps -Cllvm-args=-threads=4 -Ccodegen-units=16 \
            --extern=rules=out/librules.rlib -Clink-arg=-Wl,--unresolved-symbols=ignore-all node.rs
    )
done
