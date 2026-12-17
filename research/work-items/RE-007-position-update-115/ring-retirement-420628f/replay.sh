#!/bin/bash
set -euo pipefail
p=$(dirname "$0")
s=src/node115-position-transition
b=artifacts/node/115/hl-node
echo 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  artifacts/node/115/hl-node' | sha256sum -c -
sha256sum "$p"/{probe.rs,compare.py,replay.sh} "$s"/{Cargo.lock,src/*.rs}
rustc -vV
cargo -V
python3 -V
python3 -c 'import capstone; print(capstone.__version__)'
objdump --version |head -1
readelf -wf "$b"|grep -E 'pc=0+(4205f50|45802d0|3ce5cf0|3db0ea0)\.'
readelf -rW "$b"|grep '064df4a0 '
for pair in 4205fb0:4205ff6 42061db:42061e0 420626f:4206297 42062c6:4206318 42064cc:420651d 3ce5e51:3ce5e63 3ce5ee9:3ce5eee;do
 objdump -dw -Mintel --start-address="0x${pair%:*}" --stop-address="0x${pair#*:}" "$b"
done
mkdir -p work
t=$(mktemp -d work/risk.XXXXXXXX)
trap 'rm -rf "$t"' EXIT
export CARGO_TARGET_DIR=$PWD/$t/build
cargo fmt --manifest-path "$s/Cargo.toml" --check
for profile in dev release;do
 cargo test --offline --locked --manifest-path "$s/Cargo.toml" --profile "$profile" --quiet
 cargo build --offline --locked --manifest-path "$s/Cargo.toml" --profile "$profile"
 d=${profile/dev/debug}
 rustc --edition 2024 "$p/probe.rs" -L dependency="$t/build/$d/deps" --extern node115_position_transition="$t/build/$d/libnode115_position_transition.rlib" -o "$t/probe"
 python3 -B "$p/compare.py" "$t/probe"
done
cp "$s"/src/{tree,merge,book,ring,ring_merge}.rs "$t"
echo 'pub mod tree;pub mod merge;pub mod book;pub mod ring;mod ring_merge;pub mod physical;' >"$t/lib.rs"
for edit in 's/if capacity != 0/if false/' 's/rows.shape().0,/rows.shape().2,/' 's/retire(RingOwner::Snapshot, capacity)/retire(RingOwner::Snapshot, rows.shape().0)/';do
 sed "$edit" "$s/src/physical.rs" >"$t/physical.rs"
 rustc --edition 2024 --crate-name node115_position_transition --crate-type lib "$t/lib.rs" -o "$t/libcheck.rlib"
 rustc --edition 2024 "$p/probe.rs" --extern node115_position_transition="$t/libcheck.rlib" -o "$t/probe"
 if python3 -B "$p/compare.py" "$t/probe" 2>"$t/error";then exit 1;fi
 echo "Rejected $edit"
 grep '^AssertionError:' "$t/error"
done
