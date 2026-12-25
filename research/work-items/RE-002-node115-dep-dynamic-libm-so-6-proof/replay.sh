set -eu
export CARGO_BUILD_JOBS=2
export LC_ALL=C

out=work/libm-ema-replay
CARGO_PROFILE_RELEASE_LTO=thin CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS=true cargo +1.95.0 build -j2 --offline --locked --release --manifest-path src/node115-base/Cargo.toml --target-dir "$out" -p chrono >work/libm-cargo.log 2>&1
# Use a dedicated directory to avoid stale objects.
d=$out/release/deps
rustc +1.95.0 --crate-name emaprobe --edition 2024 -C opt-level=3 -C overflow-checks=yes -C relocation-model=pie -C codegen-units=1 -C lto=thin -C save-temps --out-dir "$out" -L dependency=$d --extern chrono=$(echo $d/libchrono-*.rlib) research/work-items/RE-001-node115-foundation-ema/main.rs
rustc +1.95.0 -Vv
python3 "$(dirname "$0")/verify.py" "$out"/emaprobe.emaprobe*.o
