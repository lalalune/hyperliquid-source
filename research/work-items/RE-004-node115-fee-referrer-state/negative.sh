set -e
P=research/work-items/RE-004-node115-fee-referrer-state
W=${TMPDIR:-/tmp}/fee-referrer-negative
run() {
  rm -rf $W && mkdir -p $W && cp -r $P/harness/b $W/b
  sed -i "s;include!(\"../../../../../../src/;include!(\"$PWD/src/;" $W/b/src/lib.rs
  sed -i "$2" $W/b/$3
  grep -c "$4" $W/b/$3 || true
  (cd $W/b && CARGO_INCREMENTAL=0 CARGO_TARGET_DIR=$W/t RUSTFLAGS="-C save-temps" cargo +1.95.0 build --release --offline --locked 2>&1 | tail -1)
  python3 - $W/t/release/deps "$1" <<PY2
import sys, importlib.util
spec = importlib.util.spec_from_file_location("s", "$P/select.py")
s = importlib.util.module_from_spec(spec); spec.loader.exec_module(s)
t = s.census.Target(); objs = s.objs(sys.argv[1])
hit = [hex(a) for h, a, n, l in s.UNITS if h == "b" and list(s.matches(t, objs, a, n))]
print("negative control:", sys.argv[2], "; harness-b windows still equal:", hit, "of 0x24a5ab0 0x2739fc0 0x273a730")
PY2
}
run "codegen-units left unset (rustc default) instead of explicit 16" "/^codegen-units = 16/d" Cargo.toml "codegen-units"
run "variant order NeedToCreateCode, NeedToTrade, Ready" "s/    NeedToTrade { required: Amount },/XX/; s/    NeedToCreateCode,/    NeedToTrade { required: Amount },/; s/^XX$/    NeedToCreateCode,/" src/lib.rs "NeedToCreateCode,"
rm -rf $W
