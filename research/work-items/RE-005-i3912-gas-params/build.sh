#!/usr/bin/env bash
# From the repository root, one fresh work directory per replay.
set -eu
p=research/work-items/RE-010-node115-gas-auction-change
packet=research/work-items/RE-005-i3912-gas-params
out="$PWD/$1"
test ! -e "$out"
mkdir -p "$out/a/b/c"
cp -r "$p/harness" "$out/a/b/c/"
ln -s "$PWD/src" "$out/src"
h=$out/a/b/c/harness
f=$h/l/src/lib.rs
cp -r src/node-runtime/vendor/serde-1.0.229 "$out/"
sed -i 's@src/node-runtime/vendor/serde-1@serde-1@' "$h/Cargo.toml"
sed -i 's/gas_auction_change::to_json(a)/serde_json::to_vec(a)/; /^fn main() {/a\    black_box(gas_auction_change::to_json as fn(\&_) -> _);' "$h/b/src/main.rs"
export CARGO_TARGET_DIR="$out/build" CARGO_BUILD_JOBS=4 CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1
export RUSTFLAGS="-C save-temps -Cllvm-args=-threads=1"
for u in 3 2; do
    cp "$p/harness/l/src/lib.rs" "$f"
    sed -i '/^#\[derive(Serialize)\]$/{N;/pub struct Other\|pub struct GasAuctionChangeParams/s/^.*\n//;P;D;}' "$f"
    sed -i 's/pub fn to_json(action: \&Action)/pub fn to_json(action: \&Base)/' "$f"
    cat "$packet/writers.rs" >> "$f"
    if [ "$u" = 3 ]; then
        sed -i 's/pub d: Option<Unvalidated<NonZeroU64>>/pub d: Count/;s/pub i: Option<Unvalidated<NonZeroU64>>/pub i: Count/' "$f"
        # Content SerializeStruct, only in the scratch copy.
        sed -i '952i\        #[inline(always)]' "$out/serde-1.0.229/src/private/ser.rs"
    else
        cp src/node-runtime/vendor/serde-1.0.229/src/private/ser.rs "$out/serde-1.0.229/src/private/"
        sed -i 's@path = "../../../../serde-1@path = "../../../../src/node-runtime/vendor/serde-1@' "$h/Cargo.toml"
    fi
    cargo +1.95.0 rustc -p gas_auction_change_bin --release --offline --locked \
        --manifest-path "$h/Cargo.toml" -- -Ccodegen-units="$u"
    mkdir "$out/$u"
    release=$out/build/release
    tag=$(find "$release/deps" -samefile "$release/gas_auction_change_bin" -printf "%f")
    cp "$release/deps/$tag".gas_auction_change-*.rcgu.o.rcgu.o \
       "$release/deps/$tag".gas_auction_change_bin.*.rcgu.o "$out/$u/"
done
