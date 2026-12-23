#!/usr/bin/env bash
# Usage: build.sh <new output directory>. One build per copy of the readers, and controls.
set -eu
out=$(realpath -m "$1")
mkdir "$out"
root=$PWD
here=$(cd "$(dirname "$0")" && pwd)
items=$root/research/work-items
rustc +1.95.0 -Vv
# The foundation clock is a separate crate with its own optimisation boundary, as in RE-011-evm-hyper-seq-2fc0e20.
RUSTFLAGS="-Cembed-bitcode=yes" CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS=true \
    cargo +1.95.0 build -j5 --manifest-path src/node115-base/Cargo.toml --release \
    --lib --locked --offline --target-dir "$out/clock"
clock=$out/clock/release/deps
lib=("$clock"/libchrono-*.rlib)
test "${#lib[@]}" = 1
base=$out/clock/release/libnode115_base.rlib
sym=$(nm --defined-only "$base" 2>/dev/null | awk '/ T _ZN12node115_base4time11unix_millis17h/{print $3}')
test "$(echo "$sym" | wc -w)" = 1

cp -R "$items/RE-011-node115-evm-json-readers/harness" "$out/src"
cd "$out/src"
# serde_json 1.0.152, as in RE-011-evm-block-json-22eb590.
json=$root/src/global-constants/vendor/serde_json-1.0.152
sed -i "s#\.\./\.\./\.\./\.\./\.\./src/#$root/src/#g; s#\.\./\.\./\.\./\.\./#$root/#g
        s#src/node-runtime/vendor/serde_json-1.0.154#src/global-constants/vendor/serde_json-1.0.152#g
        s#1\.0\.154#1.0.152#g" Cargo.toml Cargo.lock */Cargo.toml
python3 -B - "$items/RE-011-evm-state-rmp-3197450/db.rs" l/src/node.rs l/src/lib.rs <<'PY'
import sys
db, node, lib = sys.argv[1:]
text = open(node).read()
a, b = text.index("#[derive(De)]\npub enum EvmDbSerde"), text.index("#[derive(De)]\npub struct EvmState")
text = text[:a] + open(db).read() + text[b:]
for name in ("small", "big"):
    assert text.count(f"#[inline(never)] fn {name}(") == 1
    text = text.replace(f"#[inline(never)] fn {name}(", f"fn {name}(")
open(node, "w").write(text)
text = open(lib).read()
head = "pub fn exercise_all(b: &[u8]) {\n    state::exercise_all(b);"
assert text.count(head) == 1
text = text.replace(head, head + "\n    node::KEEP();").replace("#![forbid(unsafe_code)]", "#![deny(unsafe_code)]")
open(lib, "w").write(text)
PY
sed -i 's/365 \* 24 \* 3600 \* 1000 \/ millis/(unsafe { unix_millis(\&FIRST_YEAR) }) \/ millis/
        /pub fn one_year_in/i\    #[allow(unsafe_code)] // Same Rust ABI, chrono build and compiler as node115_base::time::unix_millis.' l/src/state.rs
cat >>l/src/state.rs <<RS

const FIRST_YEAR: chrono::NaiveDateTime = chrono::NaiveDate::from_ymd_opt(1971, 1, 1).unwrap().and_hms_opt(0, 0, 0).unwrap();
extern "Rust" {
    #[link_name="$sym"]
    fn unix_millis(time: &chrono::NaiveDateTime) -> u64;
}
RS
export RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0 --remap-path-prefix=$PWD=/reconstruction/evm-json --remap-path-prefix=$json=/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json -Ldependency=$clock --extern chrono=${lib[0]} -Clink-arg=$base"
export CARGO_TARGET_DIR="$out/target"
build() {
    local name=$1; shift
    rm -f "$CARGO_TARGET_DIR"/release/deps/alt_evm_decode_bin-*
    cargo +1.95.0 rustc -p alt_evm_decode_bin -j5 --offline --locked --release -- "$@"
    mkdir "$out/$name"
    mv "$CARGO_TARGET_DIR"/release/deps/alt_evm_decode_bin-*.rcgu.o.rcgu.o "$out/$name/"
}
hop=-Cllvm-args=-import-instr-limit=70
cp -R l/src "$out/common"

# First copy: EvmBlock keeps the wire transactions; the error drops are kept as in RE-011-evm-block-json-22eb590.
sed -i 's/node::KEEP();/node::keep_errors::<u8>();/' l/src/lib.rs
cat "$items/RE-011-evm-block-json-22eb590/retain.rs" >>l/src/node.rs
build first "$hop"
build first-plain

# Second copy: converted transactions in the block (RE-011-evm-hyper-drop-3030f20), io::Error drop out of line.
cp "$out"/common/* l/src/
sed -i '/state::walk::<U256, B256>/c\    state::walk::<state::Address, Vec<node::Timed>>(std::hint::black_box(Default::default()));
        /use_it::<BuildBlockContext>/a\    use_it::<Vec<node::TransactionSigned>>(b);
        s/node::KEEP();/node::keep_drop();/' l/src/lib.rs
sed -i 's/Vec<(Time, TransactionSigned)>/Vec<Timed>/g; s/pub body: BlockBodyWire/pub body: BlockBody/; s/body: block.body/body: block.body.into()/' l/src/node.rs
cat >>l/src/node.rs <<'RS'

#[repr(C)]
#[derive(De)]
pub struct Timed(pub Time, pub TransactionSigned);
RS
sed "/^impl<'de> Deserialize<'de> for EvmBlock {/,\$d" "$items/RE-011-evm-hyper-drop-3030f20/body.rs" >>l/src/node.rs
cp l/src/node.rs "$out/node.rs"
cat "$here/keep.rs" >>l/src/node.rs
build second "$hop"
build second-plain
sed -i 's/pub mrb: Option<u64>/pub mrc: Option<u64>/' l/src/node.rs
build renamed "$hop"
cp "$out/node.rs" l/src/node.rs
sed -i '/node::keep_drop();/d' l/src/lib.rs
build nokeep "$hop"
mkdir -p l/tests
cp "$here/checks.rs" l/tests/hyper_json.rs
cargo +1.95.0 test -p alt_evm_decode -j5 --offline --locked --test hyper_json
