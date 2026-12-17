set -euo pipefail
d=$(dirname "$0")
c=src/node115-order-group-admission
rustc -Vv
readelf -wf artifacts/node/115/hl-node | grep -E 'pc=0*(593d920|5aed4a0|5b00f70|517b760|4488300|421a520)'
b=src/node115-spot-price-band
readelf -rW artifacts/node/115/hl-node | grep -E "64e6a88 .*4488300$|64e5ae8 .*421a520$"
sha256sum "$b/lib.rs" "$b/Cargo.lock"
for profile in debug release; do
    opts=(--manifest-path "$c/Cargo.toml" --offline --locked)
    if [[ $profile == release ]]; then opts+=(--release); fi
    cargo test "${opts[@]}"
    cargo build "${opts[@]}"
    cargo build --manifest-path "$b/Cargo.toml" "${opts[@]:2}"
    rustc --edition=2021 "$d/driver.rs" -L dependency="$b/target/$profile/deps" --extern node115_spot_price_band="$b/target/$profile/libnode115_spot_price_band.rlib" --extern node115_order_group_admission="$c/target/$profile/libnode115_order_group_admission.rlib" -o "work/$(basename "$d")-driver"
    python3 "$d/replay.py" "work/$(basename "$d")-driver"
done
cargo clippy --manifest-path "$c/Cargo.toml" --offline --locked --all-targets -- -D warnings
sha256sum "$c/src/conversion.rs" "$c/Cargo.lock" artifacts/node/115/hl-node
