#!/bin/sh
set -eu
root=$(pwd)
work=$1
src=research/work-items/RE-015-node115-evm-db-table-helpers/harness
test ! -e "$work/$src"
mkdir -p "$work/$src"
work=$(cd "$work" && pwd)
cp -R "$src/." "$work/$src"
mkdir -p "$work/src/node115-db"
ln -s "$root/src/node115-db/vendor" "$work/src/node115-db/vendor"
export CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1
export CARGO_TARGET_DIR="$work/target"
export LIBCLANG_PATH="${LIBCLANG_PATH:-/usr/lib/llvm-18/lib}"
export RUSTFLAGS="-C link-arg=-Wl,--emit-relocs -C link-arg=-Wl,--unresolved-symbols=ignore-all"
cd "$work/$src"
# Use the same versions of four dependencies from the project's offline vendor directory.
python3 -B - "$root" <<'PY'
from pathlib import Path
import sys, tomllib
vendor = Path(sys.argv[1]) / "src/node115-db/vendor"
path = Path("Cargo.toml")
with path.open("a") as out:
    for item in ("bindgen-0.65.1", "rocksdb-0.21.0", "prettyplease-0.2.37", "peeking_take_while-0.1.2"):
        package = tomllib.loads((vendor / item / "Cargo.toml").read_text())["package"]
        name, version = package["name"], package["version"]
        assert f"{name}-{version}" == item
        out.write(f'\n[patch.crates-io.{name}]\npath = "{vendor / item}"\n')
PY
cargo +1.95.0 rustc --release --offline -j1 --bin evm_db_table_helpers -- -C save-temps -C link-arg="-Wl,-Map,$work/link.map" -C link-arg=-Wl,--threads=1
python3 -B - "$root/$src/Cargo.lock" <<'PY'
import sys, tomllib
def deps(src):
    with open(src,"rb") as f:
        return {(p["name"],p["version"]):p.get("dependencies",[]) for p in tomllib.load(f)["package"]}
assert deps("Cargo.lock") == deps(sys.argv[1])
print("same Cargo names, versions and dependency edges")
PY
