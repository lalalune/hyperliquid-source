#!/bin/bash
# Offline ThinLTO build: RE-005-i3912-json-action-readers build.sh unchanged, then its upper-mode harness main.rs
# recompiled with probe.rs (two async callers of serde_json::from_str::<Action>) in place of the plain from_str caller.
set -euo pipefail
p=$(realpath "$(dirname "$0")"); root=$(realpath "$p/../../..")
out=$(realpath -m "${1:?fresh output directory}")
[ ! -e "$out" ] || { echo "$out exists" >&2; exit 1; }
rustc +1.95.0 -Vv
mkdir "$out"
cd "$root"
bash research/work-items/RE-005-i3912-json-action-readers/build.sh "$out/base"
mkdir "$out/probe"
python3 - "$out/base/upper/main.rs" "$p/probe.rs" "$out/probe/main.rs" <<'PYS'
import sys
main, probe, dest = (open(sys.argv[1]).read(), open(sys.argv[2]).read(), sys.argv[3])
old = "    black_box(s as fn(_) -> _);\n"
assert main.count(old) == 1 and main.count("fn main() {\n") == 1
main = main.replace(old, "").replace("fn main() {\n", "fn main() {\n    black_box(run(parse_one(black_box(String::new()))));\n"
                                    "    black_box(run(parse_two(black_box(String::new()))));\n")
open(dest, "w").write(main + probe)
PYS
d=$out/base/deps/x86_64-unknown-linux-gnu/release/deps
opts=(--edition=2021 --target x86_64-unknown-linux-gnu -Ldependency="$d" -Ldependency=$out/base/deps/release/deps -Copt-level=3
 -Cembed-bitcode=yes -Coverflow-checks=on --out-dir "$out/probe" -Ccodegen-units=16)
for name in serde serde_json rmp_serde tikv_jemallocator; do
 f=("$d"/lib"$name"-*.rlib); test "${#f[@]}" = 1; opts+=(--extern "$name=${f[0]}")
done
rustc +1.95.0 "${opts[@]}" --crate-name alt_action_harness \
 --extern node115_alt_trading_action_deserialize=$out/base/libnode115_alt_trading_action_deserialize.rlib \
 -Clto=thin -Csave-temps -Cllvm-args=-threads=4 --cfg 'feature="io-drop-value"' "$out/probe/main.rs"
nm -S --radix=d "$out/probe/alt_action_harness" | grep '10serde_json2de8from_str' | cut -c18-
