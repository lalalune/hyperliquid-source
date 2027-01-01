#!/usr/bin/env bash
set -eu
if [ "$#" -lt 1 ] || [ "$#" -gt 2 ] || { [ "$#" -eq 2 ] && [ "$2" != --reverse ]; }; then
    echo "usage: $0 <arg1> [--reverse]" >&2
    exit 2
fi
p=$(dirname "$0")
src=research/work-items/RE-001-node115-foundation-spawn-wrapper
(cd "$src" && sha256sum --quiet -c MANIFEST.sha256)
mkdir -p work/iter22
d=$(mktemp -d work/iter22/wait-XXXXXXXX)
mkdir -p "$d/crate/src"
cp "$src"/crate/Cargo.{toml,lock} "$d/crate/"
cp "$p/main.rs" "$d/crate/src/"
if test "${2:-}" = --reverse; then
    python3 - "$d/crate/src/main.rs" <<'PYTHON'
from pathlib import Path
import sys
path = Path(sys.argv[1])
source = path.read_text()
old = "    f: F,\n    name: &'static str,"
assert old in source
source = source.replace(old, "    name: &'static str,\n    f: F,")
path.write_text(source.replace('blocking(move || worker(item), "async_wait_inner")',
                               'blocking("async_wait_inner", move || worker(item))'))
PYTHON
fi
RUSTFLAGS='-Csymbol-mangling-version=v0' cargo +1.95.0 rustc --manifest-path "$d/crate/Cargo.toml" \
    --locked --offline -j4 --release --target x86_64-unknown-linux-gnu --target-dir "$1" -- -Csave-temps
