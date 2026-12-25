#!/usr/bin/env bash
# build.sh OUT CASE UNITS: compile the source of a registered neighbour with the one change of CASE, leave the objects in OUT/objects
#   twap     RE-006-node115-orderbook-p03-twap-validate-57caa40 + twap.patch
#   hip3     RE-007-node115-hip3-order-check-wire-id, unchanged (its second instance)
#   deque    RE-002-node115-alloc-ring-row-units with key () and a value of 38 words
#   records  RE-008-i3926-vote-payment-5afe850 with records.rs and the published rmp-serde
#   rows     RE-002-node115-json-entry-rows + rows.patch
#   state    RE-002-node115-state-sequence-writers-c, unchanged
# NO_PATCH=1 leaves the change out (the control).
set -eu
here=$(cd "$(dirname "$0")" && pwd); items=$(dirname "$here"); root=$(cd "$items/../.." && pwd)
mkdir -p "$1"; out=$(cd "$1" && pwd); mode=$2 units=$3; rm -rf "$out/src" "$out/objects" "$out/target"; mkdir -p "$out/src" "$out/objects"
export CARGO_INCREMENTAL=0 CARGO_TARGET_DIR="$out/target"; keep=${NO_PATCH:-}; cd "$out/src"
fix() { sed -i -E "s#\"(\.\./)+(src/)#\"$root/\2#; s#\"(\.\./)+(RE-)#\"$items/\2#" "$@"; }
case $mode in
twap)
    cp "$items"/RE-006-node115-orderbook-p03-twap-validate-57caa40/*.rs .
    [ -n "$keep" ] || patch -s -p1 < "$here/twap.patch"
    flags="--edition=2024 -Copt-level=3 -Coverflow-checks=true -Aunexpected_cfgs -Awarnings -Crelocation-model=pie"
    rustc +1.95.0 $flags -Ccodegen-units="$units" --crate-type=rlib --crate-name lib lib.rs
    rustc +1.95.0 $flags -Clto=thin -Csave-temps '-Clink-arg=-Wl,--unresolved-symbols=ignore-all' -L . --extern lib=liblib.rlib --crate-name main main.rs
    mv main.*.rcgu.o "$out/objects/" ;;
hip3)
    cp -r "$items/RE-007-node115-hip3-order-check-wire-id/probe/." .; fix Cargo.toml */Cargo.toml
    cargo +1.95.0 rustc --release --offline --locked -j"${JOBS:-4}" --config "profile.release.codegen-units=$units" -- -Csave-temps -Clinker=true
    find "$out/target/release/deps" -name '*.rcgu.o' -exec mv {} "$out/objects/" \; ;;
deque)
    words=38; [ -z "$keep" ] || words=26
    sed "s@L1_MAP@$root/src/node115-base/src/l1_map.rs@;s@= KEY;@= ();@;s@= VAL;@= O<$words>;@" "$items/RE-002-node115-alloc-ring-row-units/probe.rs" > p.rs
    rustc +1.95.0 --edition=2024 -Copt-level=3 -Coverflow-checks=yes -Awarnings -Csymbol-mangling-version=v0 -Clto=thin --crate-name=p \
        --emit=obj -Ccodegen-units="$units" -Csave-temps --out-dir "$out/objects" p.rs ;;
records)
    base=RE-008-node115-consensus-identity-batch-31/harness; cp -r "$items/$base/." .; fix Cargo.toml */Cargo.toml
    if [ -n "$keep" ]; then cp "$items/RE-008-i3926-vote-payment-5afe850/payload.rs" src/main.rs; else cp "$here/records.rs" src/main.rs; fi
    RUSTFLAGS=-Csave-temps cargo +1.95.0 build --release --offline --locked -j"${JOBS:-4}" --target x86_64-unknown-linux-gnu \
        --config "profile.release.codegen-units=$units"
    find "$out/target/x86_64-unknown-linux-gnu/release/deps" -name '*.rcgu.o' -exec mv {} "$out/objects/" \; ;;
rows)
    cp -r "$items/RE-002-node115-json-entry-rows/harness/." .; fix Cargo.toml
    [ -n "$keep" ] || patch -s -p1 < "$here/rows.patch"
    cargo +1.95.0 rustc --release --offline -j"${JOBS:-4}" --no-default-features --config "profile.release.codegen-units=$units" \
        -- -Csave-temps -Csymbol-mangling-version=v0
    find "$out/target/release/deps" -name '*.rcgu.o' -exec mv {} "$out/objects/" \; ;;
state)
    bash "$items/RE-002-node115-state-sequence-writers-c/build.sh" "$out" all "$units" ;;
*) echo "unknown case $mode" >&2; exit 2 ;;
esac
rm -rf "$out/target"
