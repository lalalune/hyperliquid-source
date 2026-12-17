set -euo pipefail
d=$(dirname "$0")
c=src/node115-order-group-admission
rustc -Vv
readelf -wf artifacts/node/115/hl-node | grep -E 'pc=0*(63efe40|517b760|5a01110|5a00e70|5b00f70)'
readelf -rW artifacts/node/115/hl-node | grep "064e1890 .*RELATIVE .*63efe40"
for profile in debug release; do
    opts=(--manifest-path "$c/Cargo.toml" --offline --locked)
    if [[ $profile == release ]]; then opts+=(--release); fi
    cargo test "${opts[@]}"
    cargo build "${opts[@]}"
    rustc --edition=2021 "$d/driver.rs" --extern node115_order_group_admission="$c/target/$profile/libnode115_order_group_admission.rlib" -o "work/$(basename "$d")-driver"
    python3 "$d/replay.py" "work/$(basename "$d")-driver"
done
cargo clippy --manifest-path "$c/Cargo.toml" --offline --locked --all-targets -- -D warnings
sha256sum "$c/src/conversion.rs" "$c/Cargo.lock" artifacts/node/115/hl-node
