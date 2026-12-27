#!/usr/bin/env bash
# RE-002 #11364, RE-001 #3906. Compile the source probes only.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
out=${1:?supply a fresh directory below work/}
[[ $out == work/* && $out != *..* && ! -e $out ]]
mkdir "$out"
out=$(realpath "$out")
items=research/work-items
rustc +1.95.0 -Vv
cargo +1.95.0 -V
python3 -c 'import elftools, platform; print(platform.python_version(), "pyelftools", elftools.__version__)'

build_rows() {
    local packet=$1 dest="$out/$1" manifest=$2 bin=$3 pkg=$4 units=$5
    shift 5
    mkdir "$dest"
    RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0" CARGO_INCREMENTAL=0 \
        cargo +1.95.0 build --locked --offline -j3 --release --bin "$bin" \
        --manifest-path "$manifest/Cargo.toml" --target-dir "$out/build-$packet" "$@" \
        --config "profile.release.package.$pkg.codegen-units=$units" >"$dest.log" 2>&1 || {
            tail -30 "$dest.log" >&2
            return 1
        }
    find "$out/build-$packet" -name "$bin-*.$pkg-*.rcgu.o.rcgu.o" -exec cp -t "$dest" {} +
    echo "$packet $(find "$dest" -name '*.o' | wc -l) objects"
}
map=RE-001-node115-untriggered-map-27ffea0
build_rows "$map" "$items/$map" map_rows_bin map_rows 6 --target x86_64-unknown-linux-gnu &
cargo_pid=$!
build_rows RE-007-node115-risk-deficit-rows src/node115-risk-deficit-rows recon rows 8

l1=RE-001-node115-l1map-composite-rows
mkdir "$out/$l1" "$out/l1"
rust=(rustc +1.95.0 --edition=2024 --target=x86_64-unknown-linux-gnu -Copt-level=3
      -Coverflow-checks=on -Ccodegen-units=8 --out-dir "$out/l1" -Csymbol-mangling-version=v0)
"${rust[@]}" --crate-type=lib -Clinker-plugin-lto "$items/$l1/rows.rs"
"${rust[@]}" --crate-type=cdylib -Clto=thin -Csave-temps --extern "rows=$out/l1/librows.rlib" "$items/$l1/driver.rs"
cp "$out"/l1/driver.rows.*.rcgu.o "$out/$l1/"
python3 -B - "$out" <<'PY'
from pathlib import Path
import runpy
import sys
source = Path('research/work-items/RE-009-node115-abci-outcome-map-conversions')
probe = runpy.run_path(str(source / 'record.py'))
probe['THIN'][0] = '-Ccodegen-units=8'
probe['rustc'](Path(sys.argv[1]) / source.name, only=('insert',))
PY
wait "$cargo_pid"
