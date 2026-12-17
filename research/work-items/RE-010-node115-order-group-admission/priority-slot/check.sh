set -euo pipefail
q=$(dirname "$0")
c=src/node115-order-group-admission
b=artifacts/node/115/hl-node
mkdir -p work
rustc -Vv
readelf -Wl "$b"|grep LOAD
readelf -wf "$b"|grep -E 'pc=0*(59316a0|3bf0630)'
sha256sum "$b" "$c"/src/conversion{.rs,/*.rs} "$c/Cargo.lock" "$q"/../prepared-storage/driver.rs "$q"/../../RE-010-node115-action-delay-seconds/probes.py tools/action_wire_signing_digest_115.py
# Reuse the earlier packet's known good asset and allocation tracer.
sed -n '1,82p' "$q/../prepared-storage/driver.rs" |sed 's/, ProjectionError//;s/io::{self, Write},//; /fn collect_costs/{n;s/unreachable!()/Ok(())/;}; /fn requirement/{n;s/unreachable!()/Ok(0)/;}; /fn balance/{n;s/unreachable!()/0/;}' >work/fixture.rs
cat >>work/fixture.rs <<'RS'
pub fn run(input:&[u8;88],cfg:&[u8;64],rows:&[InputRow],seed:Image)->(Image,u8){
RS
sed -n '85,110p' "$q/../prepared-storage/driver.rs"|sed '/let book/i state[0x43c8..0x4408].copy_from_slice(cfg);' >>work/fixture.rs
cat >>work/fixture.rs <<'RS'
let mut heap=Trace::default();
let mut output=[0xaa;112];
let batch=book.prepare_checked(input,rows,Storage::Track(&mut heap),&mut State,&mut output,seed).unwrap();
if let Batch::Rejected([error])=batch {assert_eq!(error,output);}
(output,heap.calls.len() as u8)
}
RS
cp "$q/driver.rs" work/priority_driver.rs
for i in 1 2; do
 rustc --edition=2021 --crate-type lib -O --emit=obj "$c/src/conversion/priority.rs" -o work/pri$i.o
 section=$(objdump -h work/pri$i.o|awk '/5check/{print $2;exit}')
 objcopy --dump-section "$section=work/pri$i.bin" work/pri$i.o
done
cmp work/pri{1,2}.bin
objdump -dr -Mintel work/pri1.o
cargo fmt --manifest-path "$c/Cargo.toml" -- --check
for profile in debug release; do
 opts=(--manifest-path "$c/Cargo.toml" --offline --locked)
 if [[ $profile == release ]]; then opts+=(--release); fi
 cargo test "${opts[@]}"
 cargo build "${opts[@]}"
 rustc --edition=2021 work/priority_driver.rs --extern node115_order_group_admission="$c/target/$profile/libnode115_order_group_admission.rlib" -o work/priority-driver
 python3 -B "$q/replay.py" "$profile"
done
cargo clippy --manifest-path "$c/Cargo.toml" --offline --locked --all-targets -- -D warnings
cmp work/priority.json "$q/body.json"
