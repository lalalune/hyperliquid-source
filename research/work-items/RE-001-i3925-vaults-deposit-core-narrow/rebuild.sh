set -eu
p=research/work-items/RE-001-i3925-vaults-deposit-core-narrow
t=${1:?empty target directory}
rustc +1.95.0 -V
CARGO_INCREMENTAL=0 RUSTFLAGS=-Csave-temps cargo +1.95.0 build --release --offline --locked --manifest-path $p/harness/Cargo.toml --target-dir "$t" 2>&1 | tail -1
python3 -B $p/compare.py "$t/release/deps" 1
echo -n "withdraw_check size: "; python3 -B research/work-items/RE-001-i3925-p01-deposit-core/packet.py --sizes "$t/release/deps" withdraw_check
python3 -B research/work-items/RE-001-i3925-p01-withdraw-gate/packet.py --verify "$t/release/deps"
