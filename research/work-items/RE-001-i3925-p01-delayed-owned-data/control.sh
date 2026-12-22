set -eu
p=research/work-items/RE-001-i3925-p01-delayed-owned-data
t=${1:?empty target directory}
R=$(pwd)
mkdir -p "$t/a/b/c" "$t/pkt"
ln -s "$R/src" "$t/src"
cp -R $p/harness "$t/a/b/c/"
cp $p/plan.json "$t/pkt/"
echo "control: the data writer takes the struct compound by value, as the borrowed probe writer does"
sed -i "s/fn delayed_owned(s: &mut OwnedFields<'_>, v: &Delayed)/fn delayed_owned(mut s: OwnedFields<'_>, v: \&Delayed)/" "$t/a/b/c/harness/src/main.rs"
sed -i "s/        &mut black_box(&mut Owned::new(Vec::new()))/        black_box(\&mut Owned::new(Vec::new()))/" "$t/a/b/c/harness/src/main.rs"
grep -n "fn delayed_owned" "$t/a/b/c/harness/src/main.rs"
CARGO_INCREMENTAL=0 RUSTFLAGS=-Csave-temps cargo +1.95.0 build --release --offline --locked --manifest-path "$t/a/b/c/harness/Cargo.toml" --target-dir "$t/t" 2>&1 | tail -1
python3 -B $p/packet.py --sizes "$t/t/release/deps" delayed_owned
python3 -B $p/packet.py --packet "$t/pkt" --write "$t/t/release/deps" 2>&1 | grep -E "^FAIL|AssertionError" || true
