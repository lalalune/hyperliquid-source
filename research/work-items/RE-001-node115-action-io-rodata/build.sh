#!/usr/bin/env bash
set -euo pipefail
out=${1:?new work directory}
test ! -e "$out"
mkdir -p "$out"
bash research/work-items/RE-005-i3912-action-u8/build.sh "$out/u8lib" "$out/deps"
folder="$out/u8/x86_64-unknown-linux-gnu/release/deps"
mkdir -p "$folder"
for obj in "$out/u8lib/input"/*.rcgu.o; do
    ln -s "$(realpath "$obj")" "$folder/${obj##*/}.rcgu.o"
done
p=research/work-items/RE-010-i3912-action-serializer-match
for mode in spot stream;do
 d="$out/$mode/x86_64-unknown-linux-gnu/release/deps"
 mkdir -p "$d"
 python3 -B - "$p" "$mode" "$d" <<'PY'
from pathlib import Path
import sys
sys.path.insert(0,sys.argv[1])
from generate import SCHEMA, VARIANTS, source
d=Path(sys.argv[3])
(d/'serializer.rs').write_text(source(sys.argv[2]))
(d/'variants.rs').write_bytes(VARIANTS.read_bytes())
(d/'dispatch_model.rs').write_bytes(SCHEMA.read_bytes())
PY
 (cd "$d" && rustc +1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=on -Clto=thin \
     --crate-name=serializer --crate-type=lib --emit=obj,link serializer.rs &&
     ln -s serializer.o serializer.rcgu.o.rcgu.o)
done
d=research/work-items/RE-005-node115-action-serialize-dispatch
h=research/work-items/RE-005-node115-wave20-rmp-serde-a-census/harness
python3 -B "$d/gen_source.py" "$d/arms.tsv" "$out/action_serialize.rs"
cmp "$d/action_serialize.rs" "$out/action_serialize.rs"
RUSTFLAGS="-C save-temps" cargo +1.95.0 build --offline --locked --release \
    --target-dir "$out/wave" --manifest-path "$h/Cargo.toml"
libs="$out/wave/release/deps"
args=()
for name in serde rmp_serde tikv_jemallocator; do
    files=("$libs"/lib"$name"-*.rlib)
    test "${#files[@]}" = 1
    args+=(--extern "$name=${files[0]}")
done
dir="$out/serde-objects"
mkdir "$dir"
rustc +1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=yes -Clto=thin \
    -Ccodegen-units=16 -Csave-temps --target x86_64-unknown-linux-gnu --crate-type bin \
    --crate-name re005_action_serialize "${args[@]}" -L "dependency=$libs" \
    --out-dir "$dir" "$d/action_serialize.rs"
folder="$out/rmp/x86_64-unknown-linux-gnu/release/deps"
mkdir -p "$folder"
for obj in "$dir"/*.rcgu.o; do
    ln -s "$(realpath "$obj")" "$folder/${obj##*/}.rcgu.o"
done
