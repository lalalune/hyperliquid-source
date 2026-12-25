set -euo pipefail
h=research/work-items/RE-002-node115-sysroot-residual-census/harnesses/rsc5_nearfix_rv2
RUSTFLAGS='-C save-temps -C symbol-mangling-version=v0' cargo +1.95.0 build --release --offline --locked --target-dir "${1:?output directory}" -j3 --target x86_64-unknown-linux-gnu --manifest-path "$h/Cargo.toml"
