#!/bin/bash
# Compile the outer writers independently of the trigger probes.
set -eu
p=research/work-items/RE-001-node115-residual-twap-json
root=$1
for pass in first repeat; do
    for market in Perp Spot; do
        d=$root/order-$pass-$market
        mkdir -p "$d"
        cp -R "$root/$pass-$market/harness" "$d/"
        h=$d/harness
        case $market in
            Perp) omit=Spot ;;
            Spot) omit=Perp ;;
        esac
        sed -i '/^fn main()/a\    black_box(f::<Vec<EventTime>> as fn(\&_) -> _);' "$h/src/main.rs"
        python3 - "$h/src/twap.rs" "$p/order.rs" <<'PY'
from pathlib import Path
import sys
p = Path(sys.argv[1])
s = p.read_text()
a = s.rindex('#[derive(Serialize)]', 0, s.index('pub struct TwapOrder<M>'))
p.write_text(s[:a]+Path(sys.argv[2]).read_text()+s[s.index('pub struct Perp;'):])
PY
        RUSTFLAGS='-C save-temps' cargo +1.95.0 rustc --release --offline --locked -j 4 \
            --target-dir "$d/target" --bin named --manifest-path "$h/Cargo.toml" -- \
            -Cmetadata=ord"$omit"
    done
done
