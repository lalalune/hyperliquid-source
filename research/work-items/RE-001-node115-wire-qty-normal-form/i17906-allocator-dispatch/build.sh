set -eu
h=research/work-items/RE-004-node115-wire-qty-decimal-string/harness
for i in sp1 sp2; do
  RUSTFLAGS="-C save-temps" cargo build --manifest-path "$h/Cargo.toml" -p hl_wq115_bin \
    --features tikv-jemallocator/stats,tikv-jemallocator/profiling \
    --release --target x86_64-unknown-linux-gnu --offline --locked -j4 \
    --target-dir work/i17906/$i
done
