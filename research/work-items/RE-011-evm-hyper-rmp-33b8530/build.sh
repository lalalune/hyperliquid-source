#!/usr/bin/env bash
# Usage: build.sh <new output directory>. Two source layouts, one matching build each, and controls.
set -eu
out=$(realpath -m "$1")
mkdir "$out"
here=$(cd "$(dirname "$0")" && pwd)
state=$here/../RE-011-evm-state-rmp-3197450
parent=research/work-items/RE-011-evm-hyper-drop-3030f20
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
serde=( "$HOME"/.cargo/registry/src/*/serde_core-1.0.229 )
rmp=( "$HOME"/.cargo/registry/src/*/rmp-serde-1.3.0 )

edit() { # <node.rs>: EvmDb as in the state packet, no inlining attributes, clock behind the crate boundary
    python3 -B - "$state/db.rs" "$here/block.rs" l/src/node.rs <<'PY'
import sys
db, block, path = open(sys.argv[1]).read(), open(sys.argv[2]).read(), sys.argv[3]
text = open(path).read()
a, b = text.index("#[derive(De)]\npub enum EvmDbSerde"), text.index("#[derive(De)]\npub struct EvmState")
text = text[:a] + db + text[b:]
hand = text.find("impl<'de> Deserialize<'de> for EvmBlock {")
if hand >= 0:
    assert text[hand:].count("\nimpl") == 0
    text = text[:hand] + block
for name in ("small", "big"):
    assert text.count(f"#[inline(never)] fn {name}(") == 1
    text = text.replace(f"#[inline(never)] fn {name}(", f"fn {name}(")
open(path, "w").write(text)
PY
    sed -i 's/365 \* 24 \* 3600 \* 1000 \/ millis/(unsafe { unix_millis(\&FIRST_YEAR) }) \/ millis/' l/src/state.rs
    cat >>l/src/state.rs <<RS

const FIRST_YEAR: chrono::NaiveDateTime = chrono::NaiveDate::from_ymd_opt(1971, 1, 1).unwrap().and_hms_opt(0, 0, 0).unwrap();
extern "Rust" {
    #[link_name="$sym"]
    fn unix_millis(time: &chrono::NaiveDateTime) -> u64;
}
RS
    sed -i '1s/forbid/deny/' l/src/lib.rs
    sed -i '/pub fn one_year_in/i\    #[allow(unsafe_code)] // Same Rust ABI, chrono build and compiler as node115_base::time::unix_millis.' l/src/state.rs
    export RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0 --remap-path-prefix=$PWD=/reconstruction/system-seq --remap-path-prefix=${serde[0]}=/home/ubuntu/hl/code_Mainnet/z_vendor/serde_core --remap-path-prefix=${rmp[0]}=/home/ubuntu/hl/code_Mainnet/z_vendor/rmp-serde -Ldependency=$clock --extern chrono=${lib[0]} -Clink-arg=$base"
}
build() {
    local name=$1; shift
    rm -f "$CARGO_TARGET_DIR"/release/deps/alt_evm_decode_bin-*
    cargo +1.95.0 rustc -p alt_evm_decode_bin -j5 --offline --locked --release --features bytes-seq -- "$@"
    mkdir "$out/$name"
    mv "$CARGO_TARGET_DIR"/release/deps/alt_evm_decode_bin-*.rcgu.o.rcgu.o "$out/$name/"
}
hop=-Cllvm-args=-import-instr-limit=70

# Layout 1: EvmBlock keeps the wire transactions, conversion derived with serde(try_from).
mkdir "$out/one"
cp -R research/work-items/RE-011-alt-evm-decoders/harness "$out/one/src"
(cd "$out/one/src"; export CARGO_TARGET_DIR="$out/one/target"; edit; build wire "$hop"; build wire-plain)
rm -rf "$out/one/target"

# Layout 2: EvmBlock holds converted transactions (RE-011-evm-hyper-drop-3030f20), conversion written out.
sed '/^serde=(/,$d' "$parent/build.sh" >"$out/setup.sh"
cp "$parent/body.rs" "$out/"
bash "$out/setup.sh" "$out/two"
cd "$out/two/src"
export CARGO_TARGET_DIR="$out/two/target"
edit
build lifted "$hop"
build lifted-plain
cp l/src/node.rs "$out/node.rs"
sed -i '/^impl Drop for EvmDb/d' l/src/node.rs
build nodrop "$hop"
sed 's/pub mrb: Option<u64>/pub mrc: Option<u64>/' "$out/node.rs" >l/src/node.rs
build renamed "$hop"
cp "$out/node.rs" l/src/node.rs
cat "$here/checks.rs" >>l/src/lib.rs
cargo +1.95.0 test -p alt_evm_decode -j5 --offline --locked --features bytes-seq --lib hyper_evm_checks
