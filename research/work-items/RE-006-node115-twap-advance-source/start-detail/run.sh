set -euo pipefail
d=$(dirname "$0")
s=src/node115-twap-advance
w=$1
mkdir -p "$w"
rustc -Vv
cargo -V
sha256sum "$s"/{lib.rs,detail.rs,tests/detail.rs} src/node115-packed-millis/lib.rs
python3 "$d/../verify.py" >"$w/old.log"
python3 "$d/../reference.py"
for profile in debug release; do
    options=()
    if [ "$profile" = release ]; then options+=(--release); fi
    cargo test --offline --locked "${options[@]}" --manifest-path "$s/Cargo.toml"
done
cargo fmt --manifest-path "$s/Cargo.toml" -- --check
cargo clippy --offline --locked --all-targets --manifest-path "$s/Cargo.toml" -- -D warnings
cargo test --offline --locked --manifest-path src/node115-orderbook/Cargo.toml
cargo build --offline --locked --release --manifest-path "$s/Cargo.toml"
rustc --edition 2024 -O "$d/rows.rs" -L dependency="$s/target/release/deps" --extern node115_twap_advance="$s/target/release/libnode115_twap_advance.rlib" -o "$w/rows"
python3 "$d/check.py" "$w/rows" >"$w/detail.log"
tail -3 "$w/detail.log"
