#!/usr/bin/env bash
# RE-001 #3914. Use the existing sequence and JSON source variants with the same staged state.
set -euo pipefail
d=$(realpath "$1")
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
for tag in seq agentjson owned; do
 dir="$d/$tag"
 mkdir -p "$dir"
 sed '/^fn main()/,$d' "$src/b/src/main.rs" > "$dir/main.rs"
 cfg=() extra=()
 input=research/work-items/RE-001-agent-seq-180fd00/seq.rs
 if [[ $tag == seq ]];then
    echo 'fn main() { std::hint::black_box(seq::skip as fn(&[u8]) -> _); std::hint::black_box(seq::read as fn(&[u8]) -> _); }' >> "$dir/main.rs"
 else
    sed 's/SeqMap<User, (Address, Time)>/SeqMap<User, std::collections::BTreeSet<(Address, Time)>>/' "$input" > "$dir/seq.rs"
    cat >>"$dir/seq.rs" <<'RS'

#[inline(never)]
pub fn json(text: &str) -> serde_json::Result<AgentTracker> {
    serde_json::from_str(text)
}
RS
    if [[ $tag == owned ]];then
      cp "$dir/seq.rs" "$dir/pending.rs"
      sed '/^#\[serde(transparent)\]/,$d' "$dir/pending.rs" | sed '$d' >"$dir/seq.rs"
      cat research/work-items/RE-001-agent-pending-3029af0/owner.rs >>"$dir/seq.rs"
      sed -n '/^pub fn skip/,$p' "$dir/pending.rs" | sed '1i#[inline(never)]' >>"$dir/seq.rs"
    else
      cat research/work-items/RE-001-hyperliquidity-1a5d780/cleanup.rs >> "$dir/seq.rs"
    fi
    input="$dir/seq.rs"
    cat >> "$dir/main.rs" <<'RS'
fn main() {
    seq::io_error_users();
    std::hint::black_box(seq::read as fn(&[u8]) -> _);
    std::hint::black_box(seq::json as fn(&str) -> _);
    std::hint::black_box(seq::skip as fn(&[u8]) -> _);
}
RS
    if [[ $tag == owned ]];then sed -i '/io_error_users/d' "$dir/main.rs";else
    cfg=(-Cdebuginfo=line-tables-only)
    extra=(-Cllvm-args="-cgscc-inline-replay=$(dirname "$0")/tracker-inline.txt")
    fi
 fi
 export KEEP="$d/$tag.objects"
 mkdir "$KEEP"
 rustc +1.95.0 --crate-type=rlib --crate-name seq "${args[@]}" "${cfg[@]}" -Ccodegen-units=8 "$input" -o "$dir/libseq.rlib"
 rustc +1.95.0 --crate-name seq_bin "${args[@]}" -Ccodegen-units=2 -Clto=thin "-Clinker=$PWD/research/work-items/RE-001-node115-five-record-names/keep.sh" "${extra[@]}" --extern seq="$dir/libseq.rlib" "$dir/main.rs" --out-dir "$dir"
done
