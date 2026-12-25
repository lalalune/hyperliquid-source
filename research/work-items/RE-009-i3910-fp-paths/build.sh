#!/usr/bin/env bash
# Offline, compile-only. Run at the repository root with a new output directory.
set -euo pipefail
packet=$(cd "$(dirname "$0")" && pwd)
out=$(realpath -m "${1:?supply a fresh directory under work}")
mkdir -p "$(dirname "$out")"
mkdir "$out"
export CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1 CARGO_INCREMENTAL=0 RUSTUP_TOOLCHAIN=1.95.0
export PYTHONDONTWRITEBYTECODE=1
rustc +1.95.0 -vV
cargo +1.95.0 -V
sha256sum -c "$packet/inputs.sha256"

manifest=src/node115-db/checkpoint-hash/Cargo.toml
joins=research/work-items/RE-009-i3910-joins-reference/probe
# Use the previously recorded common virtual root of a different vendor build.
prefix=$(sed -n 's/^.*--remap-path-prefix="[$]vendor=\([^"]*\)").*/\1/p' research/work-items/RE-009-i3910-dep-relro/build.sh)
[[ "$prefix" == /* && "$prefix" != *$'\n'* ]]
CARGO_TARGET_DIR="$out/joins" cargo +1.95.0 build --manifest-path "$joins/deps/Cargo.toml" \
  --release --locked --offline -j1 -p tokio -p anyhow

dependencies() {
    local dir="$1/release/deps" name
    shift
    args+=(-L "dependency=$dir")
    for name in "$@"; do
        local files=("$dir/lib$name"-*.rlib)
        [[ ${#files[@]} == 1 && -f "${files[0]}" ]]
        args+=(--extern "$name=${files[0]}")
    done
}

for mode in primary control; do
    dest="$out/$mode"
    mkdir -p "$dest/base/src"
    cp "$joins/base/src/lu.rs" src/node115-base/src/fu.rs "$dest/base/src"
    cp "$packet/probe.rs" "$dest"
    flags=(-Coverflow-checks=yes)
    for package in ruint revm-bytecode; do
        # Cargo's spelling can differ from realpath when the checkout is a symlink.
        path=$(python3 -B - "$manifest" "$package" <<'PY'
import os, sys, tomllib
from pathlib import Path
m = Path(sys.argv[1])
pkg = sys.argv[2]
item = tomllib.loads(m.read_text())["patch"]["crates-io"][pkg]
source = m.parent / item["path"]
assert tomllib.loads((source / "Cargo.toml").read_text())["package"]["name"] == pkg
print(os.path.abspath(source))
PY
)
        mapped="$prefix/$package"
        if [[ "$mode" == control ]]; then mapped="$prefix/$(basename "$path")"; fi
        echo "$mode $(basename "$path") => $mapped"
        flags+=("--remap-path-prefix=$path=$mapped")
    done
    CARGO_TARGET_DIR="$dest/deps" RUSTFLAGS="${flags[*]}" cargo +1.95.0 build \
        --manifest-path "$manifest" --release --locked --offline -j1 \
        -p ruint -p revm-bytecode -p serde_json -p node115-db
    args=(+1.95.0 --edition 2024 --crate-type lib -Copt-level=3 -Ccodegen-units=1
          "${flags[@]}" --emit=obj -o probe.o)
    dependencies "$dest/deps" node115_db revm_bytecode serde_json
    dependencies "$out/joins" anyhow tokio
    (cd "$dest" && rustc "${args[@]}" probe.rs && sha256sum probe.o)
done
python3 -B "$packet/extract.py" "$out"
