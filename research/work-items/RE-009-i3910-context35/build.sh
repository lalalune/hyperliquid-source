#!/usr/bin/env bash
# MIT. Use the locked Foundation experiment unchanged apart from the one-job limit.
set -euo pipefail
p=$(cd "$(dirname "$0")" && pwd)
d=$1
sha256sum -c "$p/BUILD.sha256"
export CARGO_BUILD_JOBS=1 CARGO_NET_OFFLINE=true CARGO_INCREMENTAL=0 RAYON_NUM_THREADS=1
# Copy only the cached archives and sparse records used by this pinned model.
python3 -B - "$d/cargo" <<'PY'
import os
from pathlib import Path
import shutil
import sys
import tomllib

def copy(rel):
    dst = Path(sys.argv[1])/"registry"/rel
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(source/rel, dst)

source = Path(os.environ.get("CARGO_HOME", Path.home()/".cargo"))/"registry"
index, = (source/"index").glob("index.crates.io-*")
key = Path("index")/index.name
copy(key/"config.json")
lock = Path("research/work-items/RE-011-alt-evm-decoders/harness/Cargo.lock")
for p in tomllib.loads(lock.read_text())["package"]:
    if "checksum" in p:
        name, ver = p["name"], p["version"]
        prefix = (str(len(name)) if len(name)<3 else "3/"+name[0] if len(name)==3 else name[:2]+"/"+name[2:4])
        copy(key/".cache"/prefix/name)
        copy(Path("cache")/index.name/(name+"-"+ver+".crate"))
PY
export CARGO_HOME="$d/cargo"
rustc +1.95.0 -Vv
cargo +1.95.0 -V
q=research/work-items/RE-001-node115-foundation-mempool-sequence-drop
sed 's/cargo +1.95.0 rustc -j2 /cargo +1.95.0 rustc -j1 /' "$q/build.sh" >"$d/build-one.sh"
bash "$d/build-one.sh" "$d/split" split
du -sh "$d"
