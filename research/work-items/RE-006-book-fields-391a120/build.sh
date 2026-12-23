set -eu
p=research/work-items/RE-006-node115-orderbook-fde-wave3
for run in one two; do
 CARGO_HOME="$PWD/work/i89/home-$run" CARGO_TARGET_DIR="$PWD/work/i89/wave-$run" RUSTFLAGS="-C save-temps" cargo +1.95.0 build -j 4 --release --offline --locked --manifest-path "$p/harness/Cargo.toml"
done
python3 -B -m unittest tests.test_orderbook_fde_wave3_115
