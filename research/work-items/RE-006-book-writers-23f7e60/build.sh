set -eu
for run in a b; do
 for kind in fde-wave3 serde-types; do
  base=work/i90/$kind-$run
  CARGO_HOME="$PWD/$base-home" CARGO_TARGET_DIR="$PWD/$base" RUSTFLAGS="-C save-temps" cargo +1.95.0 build --offline --locked --release -j 4 --manifest-path research/work-items/RE-006-node115-orderbook-$kind/harness/Cargo.toml
 done
done
