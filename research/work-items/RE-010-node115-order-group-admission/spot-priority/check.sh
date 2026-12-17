set -euo pipefail
q=$(dirname "$0")
c=src/node115-order-group-admission
b=artifacts/node/115/hl-node
mkdir -p work
rustc -Vv
readelf -Wl "$b"|grep LOAD
readelf -wf "$b"|grep -E 'pc=0*(55650b0|517c040|5932490|3bf0630|6355830|635de30|141e251)'
readelf -rW "$b"|grep -E '^0+64df4(80|90|a0) '
sha256sum "$b" "$c"/src/conversion{.rs,/*.rs} "$c/Cargo.lock" "$q"/../prepared-storage/driver.rs tools/action_wire_signing_digest_115.py
f="$q/../prepared-storage/driver.rs"
sed -n '1,82p' "$f"|sed 's/0x10000 \*/0x600000000 + 0x10000 */' >work/spot_start_fixture.rs
echo 'fn fixture(input:&[u8;88], rows:&[InputRow],caller:Caller,heap:&mut Trace)->Result<Stage,Error>{' >>work/spot_start_fixture.rs
sed -n '85,110p' "$f" >>work/spot_start_fixture.rs
echo 'book.start_group(input,rows,caller,&mut State,heap)}' >>work/spot_start_fixture.rs
cp "$q/driver.rs" work/spot_start_driver.rs
cargo fmt --manifest-path "$c/Cargo.toml" -- --check
for profile in debug release; do
 opts=(--manifest-path "$c/Cargo.toml" --offline --locked)
 if [[ $profile == release ]]; then opts+=(--release); fi
 cargo test "${opts[@]}"
 cargo build "${opts[@]}"
 rustc --edition=2021 work/spot_start_driver.rs --extern node115_order_group_admission="$c/target/$profile/libnode115_order_group_admission.rlib" -o work/spot-start-driver
 python3 -B "$q/replay.py" "$profile"
done
cargo clippy --manifest-path "$c/Cargo.toml" --offline --locked --all-targets -- -D warnings
