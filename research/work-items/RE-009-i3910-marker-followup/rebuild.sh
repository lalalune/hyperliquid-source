#!/bin/bash
# Run inside the throwaway, isolated source tree created for the historical build.
# Use its last initialized probe and rebuild the changed Rust sources in place.
set -euo pipefail
p=research/work-items/RE-009-i3910-marker-reference
q=$(cd "$(dirname "$0")" && pwd)
w=$PWD/work/old
input=$w/calibrated
graph=$1
mode=$2
test -e "$w/results/calibrated.json"
case "$graph" in old|publish|current|repeat) ;; *) exit 2 ;; esac
case "$mode" in natural|untracked|calibrated|diagnostic|shift) ;; *) exit 2 ;; esac
dest=$PWD/work/$graph/results
mkdir -p "$dest"
test ! -e "$dest/$mode.json"
test -d "$input/$p"
test ! -L "$input/$p"
test ! "$input/$p" -ef "$p"
for file in src/node115-db/{rocksdb-checkpoint/kv.rs,src/db_home/{publish,restore}.rs}; do
    test "$input/$file" -ef "$file"
done
export RUSTUP_AUTO_INSTALL=0 CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1 RAYON_NUM_THREADS=1
export OMP_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1 MKL_NUM_THREADS=1 PYTHONDONTWRITEBYTECODE=1
export CARGO_HOME="$w/home" CARGO_TARGET_DIR="$w/target" RUSTFLAGS="-C save-temps"
unset CARGO_ENCODED_RUSTFLAGS JEMALLOC_OVERRIDE
export ROCKSDB_LIB_DIR="$(cat "$w/native-dir")" SNAPPY_LIB_DIR="$(cat "$w/native-dir")"
export ROCKSDB_STATIC=1 SNAPPY_STATIC=1
date -u
echo "graph=$graph mode=$mode"
sha256sum src/node115-db/{rocksdb-checkpoint/kv.rs,src/db_home/{publish,restore}.rs}
cp -R "$p"/{Cargo.toml,Cargo.lock,fixture.rs,probe.rs,db,base,predicates} "$input/$p/"
features=()
case "$mode" in
    untracked) features+=(--features base/untracked) ;;
    calibrated) python3 -B "$p/calibrate.py" "$input/$p" ;;
    diagnostic)
        (cd "$input/$p" && patch --batch --fuzz=0 -p0 < "$q/diagnostic.diff")
        echo '7f9ac691ee3a635c112a74ea4aeda739dfa8d71530e15be8500a77f0235155b2  db/src/db_hub.rs' | (cd "$input/$p" && sha256sum -c -)
        ;;
    shift)
        python3 -B - "$input/$p" <<'PY'
import sys
from pathlib import Path
for name in ("db/src/db_hub.rs", "base/src/fu.rs"):
    path = Path(sys.argv[1]) / name
    src = path.read_text()
    path.write_text("\n\n" + src)
PY
        ;;
esac
(cd "$input/$p"; sha256sum Cargo.toml Cargo.lock *.rs base/Cargo.toml predicates/Cargo.toml */src/*.rs)
log="$dest/../$mode.cargo.log"
(
    cd "$input"
    cargo +1.95.0 build --release --locked --offline --manifest-path "$p/Cargo.toml" "${features[@]}" > "$log" 2>&1 || { tail -60 "$log"; exit 1; }
)
grep 'Compiling marker-reference' "$log"
tail -1 "$log"
sha256sum "$log"
binary="$CARGO_TARGET_DIR/release/marker-reference"
(cd "$CARGO_TARGET_DIR/release"; sha256sum marker-reference)
python3 -B "$q/extract.py" "$binary" > "$dest/$mode.link.json"
sandbox=$(mktemp -d /tmp/mr.XXXXXXXX)
trap 'rm -rf -- "$sandbox"' EXIT
timeout 120 "$binary" "$sandbox/run" "$sandbox/tmp"
if [[ "$mode" == "shift" || "$mode" == "diagnostic" ]]; then
    python3 -B "$q/control.py" "$dest" "$binary" "$mode"
else
    python3 -B "$p/check.py" --folder "$dest" --binary "$binary" --capture "$mode"
fi
echo "PASS $graph $mode"
