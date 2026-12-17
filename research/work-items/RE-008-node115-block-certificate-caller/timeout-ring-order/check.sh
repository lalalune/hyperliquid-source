set -eu
d=$(dirname "$0")
c=src/node115-certificate-caller
export CARGO_TARGET_DIR="$PWD/work/i3926-build"
mkdir -p work
rustc -Vv
python3 -B "$d/replay.py"
for profile in debug release; do
    flag=
    if [ "$profile" = release ]; then flag=--release; fi
    cargo build --quiet --offline --locked $flag --manifest-path "$c/Cargo.toml"
    lib="$CARGO_TARGET_DIR/$profile"
    rustc --edition=2024 "$d/check.rs" -L dependency="$lib/deps" --extern node115_certificate_caller="$lib/libnode115_certificate_caller.rlib" -o work/i3926-ring
    echo "$profile"
    work/i3926-ring
done
cargo test --quiet --offline --locked --manifest-path "$c/Cargo.toml"
sha256sum artifacts/node/115/hl-node
