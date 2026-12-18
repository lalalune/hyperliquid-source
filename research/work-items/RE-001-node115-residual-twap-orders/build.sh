#!/bin/bash
set -eu
p=research/work-items/RE-001-node115-residual-twap-orders
base=research/work-items/RE-006-node115-orderbook-twap-writers
root=$1
mkdir -p "$root"
for pass in first-perp first-spot repeat-perp repeat-spot; do
    d=$root/$pass
    mkdir "$d"
    cp -R "$base/harness" "$d/"
    h=$d/harness
    sed -i 's|../../RE-012-|../../../../research/work-items/RE-012-|g' "$h/Cargo.toml"
    sed -i 's/{is_default, Address}/{is_default, H160}/' "$h/src/twap.rs"
    cat "$p/address.rs" >>"$h/src/twap.rs"
    sed -i '/^fn main() {/a\    black_box(f::<Vec<(u64, Account)>> as fn(\&_) -> _);' "$h/src/main.rs"
    case $pass in
        *-perp) sed -i '/TwapOrder<Spot>/d' "$h/src/main.rs" ;;
        *-spot) sed -i '/TwapOrder<Perp>/d' "$h/src/main.rs" ;;
    esac
    RUSTFLAGS='-C save-temps' cargo +1.95.0 rustc --release --offline --locked -j 4 \
        --target-dir "$d/target" --bin named --manifest-path "$h/Cargo.toml" -- -Cmetadata=orderbook
done
