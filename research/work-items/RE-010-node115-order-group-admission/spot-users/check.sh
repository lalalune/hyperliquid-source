set -euo pipefail
q=$(dirname "$0")
c=src/node115-order-group-admission
b=artifacts/node/115/hl-node
mkdir -p work
rustc -Vv
readelf -Wl "$b"|grep LOAD
readelf -wf "$b"|grep -E 'pc=0*(57f8ff0|3c09af0|3c4b1a0|4dc0590|57f47c0|3c11a70|4556d70|5af1ba0|593d7e0|593da30|55650b0|46aac00|46aa570|3c07600|3c087b0|421a3c0|46ec470|517c040|5932490|3bf0630|6355830|635de30|141e251)'
readelf -rW "$b"|grep -E '^0+(64dfb50|64df4(80|90|a0)|64e(5b38|6a80|4e(c0|c8|d0|d8)|5a60)) '
sha256sum "$b" "$c"/src/conversion{.rs,/*.rs,/consumer/*.rs} "$c/Cargo.lock" "$q"/../prepared-storage/driver.rs tools/action_wire_signing_digest_115.py
f="$q/../prepared-storage/driver.rs"
sed -n '1,82p' "$f"|sed 's/0x10000 \*/0x600000000 + 0x10000 */' >work/spot_trigger_fixture.rs
echo 'fn fixture(metadata:&SpotMetadata,identity:[u8;20],restricted:&[[u8;20];8],input:&[u8;88], rows:&[InputRow],caller:Caller,heap:&mut Trace)->Result<Scaled,Error>{' >>work/spot_trigger_fixture.rs
sed -n '85,110p' "$f" >>work/spot_trigger_fixture.rs
sed -i "s/identity: .*,/identity,/;s/restricted: .*,/restricted,/;s/first_tokens: .*,/first_tokens: \&[5,7],/" work/spot_trigger_fixture.rs
echo 'book.scale_first(input,rows,caller,&mut State,heap,metadata)}' >>work/spot_trigger_fixture.rs
python3 "$q/../spot-flags/prepare.py"
python3 "$q/../spot-limits/prepare.py"
python3 "$q/../spot-policy/prepare.py"
python3 "$q/../spot-backlink/prepare.py"
python3 "$q/prepare.py"
cargo fmt --manifest-path "$c/Cargo.toml" -- --check
for profile in debug release; do
 opts=(--manifest-path "$c/Cargo.toml" --offline --locked)
 if [[ $profile == release ]]; then opts+=(--release); fi
 cargo test "${opts[@]}"
 cargo build "${opts[@]}"
 rustc --edition=2021 work/users_driver.rs --extern node115_order_group_admission="$c/target/$profile/libnode115_order_group_admission.rlib" -o work/users-driver
 python3 -B work/users.py "$profile"
done
cargo clippy --manifest-path "$c/Cargo.toml" --offline --locked --all-targets -- -D warnings
sha256sum "$q"/{prepare.py,check.sh,compare.py} "$q"/../spot-backlink/prepare.py "$q"/../spot-flags/{prepare.py,driver.inc} "$q"/../spot-trigger/{driver.rs,replay.py} "$q"/../spot-limits/prepare.py "$q"/../spot-policy/prepare.py work/{users.py,users_driver.rs}
for run in 1 2; do
 rustc --edition=2021 --crate-type lib -O --emit=obj "$c/src/conversion/consumer/users.rs" -o work/users.o
 sha256sum work/users.o
 python3 "$q/compare.py"
 cmp work/rebuilt.hex "$q/rebuilt.hex"
 cmp work/users.json "$q/records.json"
done
