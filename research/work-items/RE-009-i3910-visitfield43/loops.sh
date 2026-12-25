#!/usr/bin/env bash
# Additional failed complete-layout tests for the two large exterior anchors.
set -euo pipefail
export CARGO_NET_OFFLINE=true RUSTUP_AUTO_INSTALL=0
cd "${1:?supply the output directory of build.sh}"
sed 's/for (part, slot) in parts.into_iter()/for (\&part, slot) in parts.iter()/' shared.rs > iter.rs
sed 's/parts: \[\&\[/parts: \&[\&[/;s/route(out, \[/route(out, \&[/;s/for (part, slot) in parts.into_iter()/for (\&part, slot) in parts.iter()/' shared.rs > ref.rs
sed 's/for (part, slot) in parts.into_iter().zip(slots) {/for (index, slot) in slots.iter_mut().enumerate() { let part = parts[index];/' shared.rs > index.rs
for f in shared iter ref index; do
    for n in large small; do
        opts=()
        if [[ "$n" = small ]]; then opts=(--cfg small_payload); fi
        rustc +1.95.0 --edition=2024 --crate-type=lib --crate-name visitors -Copt-level=3 \
            -Coverflow-checks=true -Ccodegen-units=1 --emit=obj "${opts[@]}" -o "$f-$n.o" "$f.rs"
    done
done
