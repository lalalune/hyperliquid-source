set -eu
d=$(dirname "$0")
c=src/node115-owned-frame-send
rustc +1.95.0 -V
sha256sum "$c"/{lib.rs,Cargo.lock}
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
for profile in debug release; do
    flags=()
    if [ "$profile" = release ]; then flags=(--release); fi
    for cmd in test build; do
        cargo +1.95.0 "$cmd" --manifest-path "$c/Cargo.toml" --locked --offline "${flags[@]}"
    done
    lib=$c/target/$profile
    rustc +1.95.0 --edition 2024 "$d/probe.rs" -L dependency="$lib/deps" --extern node115_owned_frame_send="$lib/libnode115_owned_frame_send.rlib" -o "$tmp/watch"
    "$tmp/watch"
done
