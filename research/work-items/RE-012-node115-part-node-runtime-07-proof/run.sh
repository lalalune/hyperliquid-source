set -euo pipefail
p=$(dirname "$0")
export CARGO_TARGET_DIR=$(mktemp -d work/queue07.XXXXXX)
d=$CARGO_TARGET_DIR
manifest=src/node115-peer-queue/Cargo.toml
rustc +1.95.0 -V
rustfmt +1.95.0 --edition 2021 --check --config skip_children=true src/node115-peer-queue/connect.rs "$p/probe.rs"
for profile in debug release; do
    flags=()
    if [[ $profile == release ]]; then flags=(--release); fi
    echo "$profile"
    cargo +1.95.0 test --quiet --locked --offline -j2 --manifest-path "$manifest" "${flags[@]}" | sed -E 's/; finished in .*//'
done
cargo +1.95.0 build --quiet --locked --offline -j2 --release --manifest-path "$manifest"
rustc +1.95.0 --edition=2021 -O "$p/probe.rs" -Ldependency="$d/release/deps" \
    --extern node115_peer_queue="$d/release/libnode115_peer_queue.rlib" -o "$d/probe"
"$d/probe" > "$d/results"
python3 -B "$p/check.py" "$d/results"
