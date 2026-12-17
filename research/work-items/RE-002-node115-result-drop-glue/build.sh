#!/usr/bin/env bash
# Optional fresh compile-only reproduction; static replay does not run this script.
set -euo pipefail

packet="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(cd "$packet/../../.." && pwd)"

if [[ "$(uname -sm)" != "Linux x86_64" ]]; then
    echo "an installed Linux x86-64 Rust 1.95.0 toolchain is required" >&2
    exit 2
fi
rustc_version="$(rustc +1.95.0 --version)"
cargo_version="$(cargo +1.95.0 --version)"
[[ "$rustc_version" == rustc\ 1.95.0\ * ]] || {
    echo "rustc 1.95.0 is required, found: $rustc_version" >&2
    exit 2
}
[[ "$cargo_version" == cargo\ 1.95.0\ * ]] || {
    echo "Cargo 1.95.0 is required, found: $cargo_version" >&2
    exit 2
}
rustc_host="$(rustc +1.95.0 -vV)"
if [[ "$rustc_host" != *$'host: x86_64-unknown-linux-gnu\n'* &&
      "$rustc_host" != *$'host: x86_64-unknown-linux-gnu' ]]; then
    echo "Rust host x86_64-unknown-linux-gnu is required" >&2
    exit 2
fi

export CARGO_NET_OFFLINE=true
export RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0"
for harness in bridge hyperevm; do
    target_dir="$root/work/result-drop-glue/$harness-target"
    mkdir -p "$target_dir"
    (
        cd "$packet/$harness"
        cargo +1.95.0 build --release --offline --locked \
            --target x86_64-unknown-linux-gnu --target-dir "$target_dir"
    )
done

echo "Compile-only reproduction finished; no target or harness binary was executed."
