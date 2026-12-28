#!/usr/bin/env bash
# RE-001 #3914. Hyperliquidity guard and three cleanup contexts.
set -euo pipefail
d=$(realpath "$1")
here=$(dirname "$(realpath "$0")")
cd "$here/../../.."
python3 -B "$here/hyper_build.py" "$d"
bash "$here/debug_build.sh" "$d"
src="$d/agent"
t="$d/agent-target"
lib="$t/x86_64-unknown-linux-gnu/release/deps"
args=(--edition=2021 -Csymbol-mangling-version=v0 -Copt-level=3 -Coverflow-checks=yes -Cembed-bitcode=yes -L dependency="$lib" -L dependency="$t/release/deps" --remap-path-prefix="$HOME=~")
for spec in node-runtime/vendor/serde_core-1.0.229 node-runtime/vendor/rmp-serde-1.3.0 global-constants/vendor/serde_json-1.0.152;do
 libname=${spec##*/}
 args+=("--remap-path-prefix=$PWD/src/$spec=/home/ubuntu/hl/code_Mainnet/z_vendor/${libname%-*}")
done
args+=("--remap-path-prefix=$PWD/src/node115-risk-spot-hold-reserve/vendor/hashbrown-0.15.2=/home/ubuntu/hl/code_Mainnet/z_vendor/hashbrown-0.15.2")
for dep in alt_state_decode serde rmp_serde serde_json; do
    r=("$lib/lib$dep"-*.rlib)
    test "${#r[@]}" -eq 1
    args+=(--extern "$dep=${r[0]}")
done
packet=research/work-items/RE-001-hyperliquidity-1a5d780
base="$d"/format-target/x86_64-unknown-linux-gnu/release/deps
chrono=("$base"/libchrono-*.rlib)
test "${#chrono[@]}" = 1
args+=(-L dependency="$base" --extern chrono="${chrono[0]}")
cp "$packet/guard.rs" "$d/guard.rs"
cat >>"$d/guard.rs" <<'RS'

#[no_mangle]
pub fn timestamp_to_bucket(t: &chrono::NaiveDateTime) -> u64 {
    timestamp_millis(t) / 3000
}
RS
rustc +1.95.0 --crate-type=lib --emit=obj --crate-name guard "${args[@]}" -Ccodegen-units=1 "$d/guard.rs" -o "$d/guard.o"
for tag in hp hpio hpp; do
 dir="$d/$tag"
 mkdir "$dir"
 sed '/^fn main()/,$d' "$src/b/src/main.rs" >"$dir/main.rs"
 cat >>"$dir/main.rs" <<'RS'
fn main() {
    use std::hint::black_box;
    black_box(hyp::read as fn(&[u8]) -> _);
    black_box(hyp::json as fn(&str) -> _);
    black_box(hyp::skip as fn(&[u8]) -> _);
}
RS
 cp "$packet/h.rs" "$dir/h.rs"
 if [[ $tag == hpp ]];then
 cat >>"$dir/h.rs" <<'RS'
use serde::de::{MapAccess, Visitor};
use std::fmt;
pub fn pointer_user(b: &[u8]) {
    let _ = std::hint::black_box(serde::Deserializer::deserialize_map(&mut rmp_serde::Deserializer::from_read_ref(b), KeepIo));
}
RS
 cat research/work-items/RE-001-i3914-reader-operands-115/keep_io.rs >>"$dir/h.rs"
 sed -i '/^fn main()/a\    std::hint::black_box(hyp::pointer_user as fn(&[u8]));' "$dir/main.rs"
 elif [[ $tag == hpio ]];then
    cat "$packet/cleanup.rs" >>"$dir/h.rs"
    sed -i '/^fn main()/a\    hyp::io_error_users();' "$dir/main.rs"
 fi
 export KEEP="$dir.objects";mkdir "$KEEP"
 rustc +1.95.0 --crate-type=rlib --crate-name hyp "${args[@]}" -Ccodegen-units=16 "$dir/h.rs" -o "$dir/libhyp.rlib"
 rustc +1.95.0 --crate-name hyp_bin "${args[@]}" -Ccodegen-units=2 -Clto=thin -Clinker="$PWD/research/work-items/RE-001-node115-five-record-names/keep.sh" --extern hyp="$dir/libhyp.rlib" "$dir/main.rs" --out-dir "$dir"
 cp "$d/guard.o" "$KEEP/"
 rustc +1.95.0 "${args[@]}" -Clto=thin --extern hyp="$dir/libhyp.rlib" -Clink-arg="$d/guard.o" "$here/guard_cases.rs" -o "$dir/cases"
 "$dir/cases"
done
