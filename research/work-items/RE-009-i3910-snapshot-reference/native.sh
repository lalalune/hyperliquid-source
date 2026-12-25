#!/usr/bin/env bash
# Compile the pinned native library for linking the probe. No native installation.
set -euo pipefail
src="$PWD/src/node115-risk-spot-keyed-refresh/vendor/tikv-jemalloc-sys-0.6.1+5.3.0-1-ge13ca993e8ccb9ba9847cc330696e02839f328f7"
dest=${1:?provide an empty native build directory}
python3 - "$src" <<'PY'
import hashlib, json, sys
from pathlib import Path
src = Path(sys.argv[1])
index = (src / ".cargo-checksum.json").read_bytes()
def sha(data):
    return hashlib.sha256(data).hexdigest()
if sha(index) != "7124d2b7477a443bf7539ebd818d50c288f813d20ad62a265e043ebed6ca5e1f":
    raise SystemExit("vendored package checksum index")
files = json.loads(index)["files"]
for name, expected in files.items():
    if sha((src / name).read_bytes()) != expected:
        raise SystemExit(name)
for path in (src / "jemalloc").rglob("*"):
    if path.is_file() and path.relative_to(src).as_posix() not in files:
        raise SystemExit("extra source " + path.name)
print("Verified", len(files), "vendored source files", sha(index))
PY
mkdir "$dest"
cp -R "$src/jemalloc/." "$dest"
cp "$src/configure/configure" "$dest/"
cd "$dest"
export CC=gcc-13 CFLAGS="-O2 -fPIC"
"$CC" --version | head -1
sh ./configure --with-version=5.3.0-1-ge13ca993e8ccb9ba9847cc330696e02839f328f7 \
    --disable-cxx --enable-doc=no --enable-shared=no --enable-prof --enable-stats \
    --with-jemalloc-prefix=_rjem_ --with-private-namespace=_rjem_ > config-summary.log
make -j1 lib/libjemalloc_pic.a > make.log
sha256sum lib/libjemalloc_pic.a
