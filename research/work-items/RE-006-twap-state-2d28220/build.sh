set -eu
d=work/i75/notional
mkdir -p "$d"
cp -r research/work-items/RE-006-node115-orderbook-twap-writers/harness "$d/"
sed -i 's|../../RE-012|../../../../research/work-items/RE-012|' "$d/harness/Cargo.toml"
python3 - "$d/harness/src/twap.rs" <<'PY'
from pathlib import Path
import sys
p=Path(sys.argv[1])
s=p.read_text()
state=s[s.rfind('#[derive',0,s.index('pub struct TwapState')):s.index('#[derive',s.index('pub struct TwapState'))]
p.write_text(s+state.replace('TwapState','KeyControl').replace('rename = "E"','rename = "N"'))
PY
sed -i '/fn main() {/a\    black_box(f::<Vec<(u64, KeyControl<Spot>)>> as fn(\&_) -> _);' "$d/harness/src/main.rs"
for side in a b; do
export CARGO_TARGET_DIR="$PWD/work/i75/fresh-$side"
RUSTFLAGS="-C save-temps" cargo +1.95.0 rustc --bin named --release --offline --locked -j 5 --manifest-path "$d/harness/Cargo.toml" -- -Ccodegen-units=32
prefix=$(find "$CARGO_TARGET_DIR/release/deps" -name 'named-*' -samefile "$CARGO_TARGET_DIR/release/named")
mkdir -p "$CARGO_TARGET_DIR/state"
cp "$prefix".named.*.rcgu.o "$CARGO_TARGET_DIR/state/"
done
bash research/work-items/RE-001-node115-residual-twap-orders/build.sh work/i75tw
