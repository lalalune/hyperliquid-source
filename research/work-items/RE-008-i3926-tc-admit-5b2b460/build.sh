#!/usr/bin/env bash
set -eu
packet=$(dirname "$0")
src=research/work-items/RE-008-node115-consensus-identity-batch-24/source
for kind in probe extra; do
    d=$1/$kind
    mkdir -p "$d"
    cp "$src"/{sink,rules}.rs "$d"
    if [[ $kind == extra ]]; then
        sed -i '/^    OutOfOrder {/a\    ExtraError,' "$d/rules.rs"
    fi
    sed '/^fn main() {/a\    black_box(admit as fn(_, \&Validators) -> _);' "$src/node.rs" > "$d/node.rs"
    cat "$packet/admit.rs" >> "$d/node.rs"
    (
        cd "$d"
        mkdir out
        args=(rustc +1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=yes -Clto=thin --out-dir=out)
        for n in rules sink; do
            "${args[@]}" -Ccodegen-units=1 --crate-type=rlib "$n.rs"
        done
        "${args[@]}" -Csave-temps -Ccodegen-units=16 --extern=rules=out/librules.rlib \
            --extern=sink=out/libsink.rlib -Clink-arg=-Wl,--unresolved-symbols=ignore-all node.rs
    )
done
