#!/bin/bash
set -euo pipefail
s=src/node115-spot-price-band
p=research/work-items/RE-004-node115-order-band-source
d=$p/spot-row-probes
python3 --version
rustc +1.95.0 -Vv
uname -sm
python3 "$d/replay.py" | diff -u "$d/static.log" -
python3 "$p/verify.py"
cargo +1.95.0 fmt --manifest-path "$s/Cargo.toml" -- --check
cargo +1.95.0 clippy --offline --locked --all-targets --manifest-path "$s/Cargo.toml" -- -D warnings
cargo +1.95.0 test --offline --locked --manifest-path "$s/Cargo.toml"
cargo +1.95.0 test --offline --locked --release --manifest-path "$s/Cargo.toml"
