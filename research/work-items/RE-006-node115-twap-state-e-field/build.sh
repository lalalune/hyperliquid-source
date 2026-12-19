set -eu
out=$1
d=$out/src
mkdir -p $d
cp -r research/work-items/RE-006-node115-orderbook-twap-writers/harness $d/
sed -i 's|"\.\./\.\./RE-012|"'$PWD'/research/work-items/RE-012|g; s|"\.\./\.\./\.\./\.\./|"'$PWD'/|g' $d/harness/Cargo.toml
python3 - $d/harness/src/twap.rs $d/harness/src/main.rs <<'X'
from pathlib import Path
import sys
p=Path(sys.argv[1])
s=p.read_text()
i=s.index('pub struct TwapState')
H=chr(35)+'[derive'
state=s[s.rfind(H,0,i):s.index(H,i)]
p.write_text(s+state.replace('TwapState','KeyControl').replace('rename = "E"','rename = "N"'))
m=Path(sys.argv[2]); t=m.read_text()
t=t.replace('fn main() {','fn main() {'+chr(10)+'    black_box(f::<Vec<(u64, KeyControl<Spot>)>> as fn(&_) -> _);',1)
m.write_text(t)
X
export CARGO_TARGET_DIR=$out/t
RUSTFLAGS='-C save-temps' cargo +1.95.0 rustc --bin named --release --offline --locked -j 5 --manifest-path $d/harness/Cargo.toml -- -Ccodegen-units=32
prefix=$(find $CARGO_TARGET_DIR/release/deps -name 'named-*' -samefile $CARGO_TARGET_DIR/release/named)
mkdir -p $out/state
cp $prefix.named.*.rcgu.o $out/state/
