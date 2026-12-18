set -e
P=research/work-items/RE-004-node115-fee-state-visitors
W=${TMPDIR:-/tmp}/fee-state-negative
rm -rf $W && mkdir -p $W && cp -r $P/harness $W/harness
sed -i "s;path = \"../../../../src/;path = \"$PWD/src/;" $W/harness/Cargo.toml
sed -i "s/pub struct FeeRateMap { rates: \[f64; 4\] }/pub struct FeeRateMap { a: f64, b: f64, c: f64, d: f64 }/; s/FeeRateMap { rates: x.0 }/{ let [a, b, c, d] = x.0; FeeRateMap { a, b, c, d } }/" $W/harness/l/src/exch.rs
grep -c "a: f64, b: f64, c: f64, d: f64" $W/harness/l/src/exch.rs
(cd $W/harness && CARGO_TARGET_DIR=$W/t RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0" cargo +1.95.0 build --release --offline --locked 2>&1 | tail -1)
python3 - $W/t/release/deps <<PY
import sys, importlib.util
spec = importlib.util.spec_from_file_location("census", "research/work-items/RE-008-alt-state-decoders/census.py")
c = importlib.util.module_from_spec(spec); spec.loader.exec_module(c)
fns = [(f[0], len(f[1])) for p in c.objects(sys.argv[1], "alt_state_decode") for f in c.Obj(p).funcs]
names = c.demangle([n for n, _ in fns])
key = "::UserFeeState as serde_core::de::Deserialize>::deserialize::__Visitor as serde_core::de::Visitor>::visit_seq"
print("negative control: FeeRateMap with four named f64 fields; UserFeeState visit_seq sizes",
      sorted({s for (n, s), d in zip(fns, names) if key in d}), "(target 949)")
PY
rm -rf $W
