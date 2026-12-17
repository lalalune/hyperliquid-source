#!/usr/bin/env bash
# Run from the repository root with an empty or dedicated Cargo target directory.
set -euo pipefail
r=research/work-items/RE-009-node115-router-unwind-flags
t=${1:-$(mktemp -d "$PWD/work/router.XXXXXXXX")}
export CARGO_TARGET_DIR="$t" RUSTFLAGS="-C save-temps"
cargo +1.95.0 rustc --offline --locked --release --manifest-path "$r/Cargo.toml" --bin typed-route -- -Ccodegen-units=16
sha256sum "$t/release/typed-route"
for profile in NvTestnet Ea2 SoloTestnet RpcMainnet2 SoloSandbox NvMainnet; do
    dir=$(mktemp -d "$t/home.XXXXXXXX")
    mkdir -p "$dir/hl/code"
    printf '{"aws_name":"%s"}\n' "$profile" >"$dir/hl/code/static_config"
    HOME="$dir" LINER_FLUSH_PERIOD=60 "$t/release/typed-route" "$dir" "$profile"
done
python3 -B "$r/verify_unwind.py" "$t/release/typed-route"
