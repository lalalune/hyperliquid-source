#!/usr/bin/env bash
# Optional fresh Rust object replay. Invoke at the repository root on x86-64 Linux.
set -euo pipefail
export CARGO_BUILD_JOBS=1 CMAKE_BUILD_PARALLEL_LEVEL=1 RAYON_NUM_THREADS=1
export RUSTFLAGS="-C save-temps" CARGO_NET_OFFLINE=true
unset CARGO_ENCODED_RUSTFLAGS
case "$(rustc +1.95.0 -V)" in
    "rustc 1.95.0 (59807616e 2026-04-14)") ;;
    *) exit 1 ;;
esac
rustc +1.95.0 -Vv
cargo +1.95.0 -V
p=research/work-items/RE-009-i3910-save34
base=research/work-items/RE-009-node115
mkdir -p work
out=$(mktemp -d "$PWD/work/save34.XXXXXXXX")
echo "$out"
ln -s "$PWD/src" "$out/src"
mkdir -p "$out/research/work-items"
for part in db-hub-ownership checkpoint-savep; do
    cp -R "$base-$part" "$out/research/work-items/"
done
export CARGO_TARGET_DIR="$out/target"
(
    cd "$out"
    pkg="$base-checkpoint-savep"
    # Only the scratch lock can be updated for the new local shlex dependency.
    cargo +1.95.0 metadata --offline --format-version 1 --filter-platform x86_64-unknown-linux-gnu \
        --manifest-path "$pkg/Cargo.toml" > "$out/metadata.json"
    echo "30091fe83170858ed20bb490407b05a4a6fa79b37f65de27facbb4995a957fed  $pkg/Cargo.lock" | sha256sum -c -
    cargo +1.95.0 rustc --offline --locked --release --manifest-path "$pkg/Cargo.toml" \
        --bin save-height -- -Ccodegen-units=16
)
python3 -B "$p/extract.py" "$out/target"
