#!/usr/bin/env bash
# Run at repository root. Use a new scratch directory on Linux x86-64.
set -euo pipefail
export CARGO_BUILD_JOBS=1 CARGO_NET_OFFLINE=true PYTHONDONTWRITEBYTECODE=1
a=research/work-items/RE-009-node115-archive-index-clone
p=research/work-items/RE-009-i3910-index-clone
root=$PWD
out=$(mktemp -d "${TMPDIR:-/tmp}/index-clone.XXXXXX")
echo "$out"
mkdir -p "$out/research/work-items"
ln -s "$root/src" "$out/src"
for name in db-router-construction owned-dir-lifetime; do
    q=research/work-items/RE-009-node115-$name
    ln -s "$root/$q" "$out/$q"
done
cp -R "$a" "$out/$a"
# The imported lock predates node115-db's vendored shlex dependency.
cargo +1.95.0 tree --offline --manifest-path "$out/$a/Cargo.toml" > "$out/tree.log"
echo "27d095f36ece3c69bc29d62fec606ed9c4f2b113e6edbed27d0e55b6ba7deedf  $out/$a/Cargo.lock" | sha256sum -c -
bash "$out/$a/build.sh" "$out/build"
python3 "$p/extract.py" "$out/build/release/deps" "$out/object.json"
# Only the final crate-specific symbol hash may vary with paths.
python3 - "$p/object.json" "$out/object.json" <<'PY'
from pathlib import Path
import re
import sys

def normalized(path):
    return re.sub(rb'17h[0-9a-f]{16}E"', b'17hE"', Path(path).read_bytes())

if normalized(sys.argv[1]) != normalized(sys.argv[2]):
    raise ValueError('compiler object differs')
PY
python3 "$a/controls.py" "$out/build/release/deps"
python3 "$p/verify.py"
