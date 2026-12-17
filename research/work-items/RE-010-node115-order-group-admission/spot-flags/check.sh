set -euo pipefail
q=$(dirname "$0")
c=src/node115-order-group-admission
b=artifacts/node/115/hl-node
mkdir -p work
rustc -Vv
readelf -Wl "$b"|grep LOAD
readelf -wf "$b"|grep -E 'pc=0*(3c11a70|4556d70|5af1ba0|593d7e0|593da30|55650b0|46aac00|46aa570|3c07600|3c087b0|421a3c0|46ec470|517c040|5932490|3bf0630|6355830|635de30|141e251)'
readelf -rW "$b"|grep -E '^0+(64df4(80|90|a0)|64e(5b38|6a80|4e(c0|c8|d0|d8)|5a60)) '
sha256sum "$b" "$c"/src/conversion{.rs,/*.rs,/consumer/*.rs} "$c/Cargo.lock" "$q"/../prepared-storage/driver.rs tools/action_wire_signing_digest_115.py
f="$q/../prepared-storage/driver.rs"
sed -n '1,82p' "$f"|sed 's/0x10000 \*/0x600000000 + 0x10000 */' >work/spot_trigger_fixture.rs
echo 'fn fixture(metadata:&SpotMetadata,identity:[u8;20],restricted:&[[u8;20];8],input:&[u8;88], rows:&[InputRow],caller:Caller,heap:&mut Trace)->Result<Scaled,Error>{' >>work/spot_trigger_fixture.rs
sed -n '85,110p' "$f" >>work/spot_trigger_fixture.rs
sed -i "s/identity: .*,/identity,/;s/restricted: .*,/restricted,/;s/first_tokens: .*,/first_tokens: \&[5,7],/" work/spot_trigger_fixture.rs
echo 'book.scale_first(input,rows,caller,&mut State,heap,metadata)}' >>work/spot_trigger_fixture.rs
python3 "$q/prepare.py"
cargo fmt --manifest-path "$c/Cargo.toml" -- --check
for profile in debug release; do
 opts=(--manifest-path "$c/Cargo.toml" --offline --locked)
 if [[ $profile == release ]]; then opts+=(--release); fi
 cargo test "${opts[@]}"
 cargo build "${opts[@]}"
 rustc --edition=2021 work/flag_driver.rs --extern node115_order_group_admission="$c/target/$profile/libnode115_order_group_admission.rlib" -o work/flag-driver
 python3 -B work/flag.py "$profile"
done
cargo clippy --manifest-path "$c/Cargo.toml" --offline --locked --all-targets -- -D warnings
src=$c/src/conversion/consumer/market_flags.rs
for build in a b; do
 mkdir -p work/flags-$build
 rustc -O --crate-type lib --emit=obj "$src" -o work/flags.o
 readelf -rW work/flags.o
 python3 "$q/compare.py" "$src" work/flags-$build
done
diff -r work/flags-a work/flags-b
if test -f "$q/comparison.json"; then
 for file in work/flags-a/*; do cmp "$file" "$q/${file##*/}"; done
fi
sha256sum "$q"/../spot-trigger/{driver.rs,replay.py} "$q"/{driver.inc,prepare.py,compare.py,check.sh} work/flags-a/*
