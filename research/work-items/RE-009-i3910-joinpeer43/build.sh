#!/usr/bin/env bash
# Linux #115 offline model. Capture Rust objects and link only, never run.
set -euo pipefail
p=research/work-items/RE-009-i3910-rayon41
j=$(cd "$(dirname "$0")" && pwd)
mkdir "$1"
d=$(cd "$1" && pwd)
export TMPDIR="$d" CARGO_TARGET_DIR="$d/target" CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1
export CARGO_INCREMENTAL=0 RAYON_NUM_THREADS=1
python3 -B "$p/stage.py" "$d" copy
a=research/work-items/RE-002-i3929-sysroot-btree-fromiter-census/harness/jem_abi.rs
sed 's/_rjem_je_/_rjem_/g' "$a" > "$d/adapter.rs"
rustc +1.95.0 --crate-type=lib --edition=2021 -C opt-level=3 --emit=obj "$d/adapter.rs" -o "$d/adapter.o"
export CARGO_HOME="$d/cargo"
cd "$d/research/work-items/RE-002-node115-rayon-user-rows/harness"
rustc +1.95.0 -Vv
cargo +1.95.0 -V
cargo +1.95.0 fetch --offline --locked
python3 -B "$OLDPWD/$p/stage.py" "$d" inline
cp src/main.rs "$d/main.rs"
cp src/root.rs "$d/root.rs"
bash "$j/compile.sh" "$d" baseline
