set -eu
p=$(dirname "$0")
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cargo build --release --locked --offline --target-dir "$tmp" \
    --manifest-path src/node115-digest-reference-handoff/Cargo.toml
rustc --edition=2024 -O "$p/layout.rs" -o "$tmp/layout" \
    --extern node115_digest_reference_handoff="$tmp/release/libnode115_digest_reference_handoff.rlib"
"$tmp/layout"
