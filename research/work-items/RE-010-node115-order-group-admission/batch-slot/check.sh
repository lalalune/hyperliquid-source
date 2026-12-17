set -euo pipefail
d=$(dirname "$0")
c=src/node115-order-group-admission
b=artifacts/node/115/hl-node
mkdir -p work
rustc -Vv
readelf -Wl "$b" | grep LOAD
readelf -wf "$b" | grep -E 'pc=0*(3bf0630|59316a0|517b760|55650b0|5962af0)'
readelf -rW "$b" | grep -E '64df4a0 .*635de30$|64e8130 .*5962af0$'
for profile in debug release; do
    opts=(--manifest-path "$c/Cargo.toml" --offline --locked)
    if [[ $profile == release ]]; then opts+=(--release); fi
    cargo test "${opts[@]}"
    cargo build "${opts[@]}"
    rustc --edition=2021 "$d/driver.rs" --extern node115_order_group_admission="$c/target/$profile/libnode115_order_group_admission.rlib" -o "work/$(basename "$d")-driver"
    python3 "$d/replay.py" "work/$(basename "$d")-driver" "$profile"
done
cargo clippy --manifest-path "$c/Cargo.toml" --offline --locked --all-targets -- -D warnings
sha256sum "$c"/src/conversion{.rs,/*.rs} "$c/Cargo.lock" "$b"
