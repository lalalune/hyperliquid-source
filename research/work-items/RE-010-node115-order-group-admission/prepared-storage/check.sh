set -euo pipefail
d=$(dirname "$0")
c=src/node115-order-group-admission
b=artifacts/node/115/hl-node
mkdir -p work
rustc -Vv
readelf --version | head -1
readelf -Wl "$b" | grep LOAD
readelf -wf "$b" | grep -E 'pc=0*(59316a0|5963650|5962af0|6355830|635a7a0|635de30|141e264)' >work/ob-fde
cat work/ob-fde
readelf -rW "$b" | grep -E '64df4a0 |64e8130 |64df498 |64df588 |64df480 ' >work/ob-got
cat work/ob-got
rustc --edition=2021 --crate-type=lib -Copt-level=3 --emit=obj "$d/probe.rs" -o work/obgrow.o
section=$(objdump -h work/obgrow.o | awk '/8grow_one/{print $2}')
objcopy --dump-section "$section=work/obgrow.bin" work/obgrow.o
objdump -dr -Mintel -j "$section" work/obgrow.o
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
sha256sum "$c"/src/{prepared,lib}.rs "$d"/*.rs
cmp work/ob-storage.json "$d/bodies.json"
