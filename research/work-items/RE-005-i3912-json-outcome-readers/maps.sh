#!/bin/bash
set -euo pipefail
out=$1
mkdir "$out"
base="$2/deps"
mode=${3:-both}
case "$mode" in keep|windows|io|both) ;; *) exit 2 ;; esac
d="$base/x86_64-unknown-linux-gnu/release/deps"
cfg=(--edition=2021 --target x86_64-unknown-linux-gnu -Ldependency="$d" -Ldependency="$base/release/deps" -Copt-level=3 -Cembed-bitcode=yes -Coverflow-checks=on --out-dir "$out" -Ccodegen-units=16)
for lib in serde serde_json const_hex alt_u256 bytes chrono tikv_jemallocator; do
 f=("$d"/lib"$lib"-*.rlib)
 test "${#f[@]}" = 1
 cfg+=(--extern "$lib=${f[0]}")
done
p=research/work-items/RE-002-node115-elf-json-small-map
crate=node115_alt_trading_action_deserialize
cp -r src/node115-alt-trading-action-deserialize/src "$out/src"
python3 - "$out/src/decode.rs" "$mode" <<'EDIT'
import sys
from pathlib import Path
p=Path(sys.argv[1])
s=p.read_text().replace('f.write_str("a map")', 'f.write_str("a map or a sequence of tuples")')
s=s.replace("    fn deserialize<D: Deserializer<'de>>", "    #[inline(always)]\n    fn deserialize<D: Deserializer<'de>>", 1)
if sys.argv[2] != 'windows':
    s=s.replace('rows.windows(2).any(|w| w[0].0 == w[1].0)', 'rows.array_windows().any(|[a, b]| a.0 == b.0)')
i=s.index('        struct Rows<K, V>')
j=s.index('        if d.is_human_readable()',i)
p.write_text(s[:i]+s[j:]+'\n'+s[i:j].replace('struct Rows','pub struct Rows'))
EDIT
cat "$(dirname "$0")/map_users.rs" >> "$out/src/decode.rs"
rustc +1.95.0 "${cfg[@]}" --crate-name "$crate" --crate-type rlib "$out/src/lib.rs"
cfg+=(--extern "$crate=$out/lib$crate.rlib")
sed 's/use small_map::{de::MapVisitor, SmallMap};/use node115_alt_trading_action_deserialize::{decode::Rows as MapVisitor, types::L1Map as SmallMap};/; /use {pairs::/d; /include!/d' "$p/src/main.rs" >"$out/main.rs"
cat >>"$out/main.rs" <<'RS'
use node115_alt_trading_action_deserialize::{types::{Hash, Address, UnvalidatedString}, outcome::{UnvalidatedKeyword, HintKind}};
models! {
  hint: UnvalidatedKeyword, HintKind;
  value: UnvalidatedKeyword, UnvalidatedString;
  hash: Hash, bool;
  address: Address, bool;
}
RS
sed -i 's/alloc::{GlobalAlloc, Layout}, //; /^extern "C" {/,/^static ALLOCATOR:/c\#[global_allocator]\nstatic ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;' "$out/main.rs"
if [[ "$mode" != keep ]]; then
    if [[ "$mode" == io ]]; then
    sed -i '/^\/\/\/ Other users/,/^macro_rules! models {/{ /^macro_rules! models {/!d; }; s/^            keep();/            io_error_users();/' "$out/main.rs"
    sed -i 's/, io, ptr::drop_in_place//' "$out/main.rs"
    else
    sed -i '/^            keep();/a\            io_error_users();' "$out/main.rs"
    fi
    sed -n '/^pub trait DropsIoError {/,/^#\[cfg(feature = "json")\]/p' research/work-items/RE-008-alt-state-type-decoders/harness/state/l/src/lib.rs |
     sed '/^#\[cfg(feature = "json")\]/d; /^\/\/\//d; s/size_of::/std::mem::size_of::/g' >>"$out/main.rs"
    cfg+=(--cfg 'feature="io-drop-value"')
fi
rustc +1.95.0 "${cfg[@]}" --crate-name typed_json -Clto=thin -Csave-temps -Clinker=true -Cllvm-args=-threads=3 "$out/main.rs"
