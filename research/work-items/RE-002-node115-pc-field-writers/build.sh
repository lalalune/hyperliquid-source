#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
set -euo pipefail
p=$(realpath "$(dirname "$0")")
root=$(realpath "$p/../../..")
cd "$root"
sha256sum -c <<<'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  artifacts/node/115/hl-node'
[[ $(rustc +1.95.0 -vV | grep '^host:') = 'host: x86_64-unknown-linux-gnu' ]]
rustc +1.95.0 -V
sha256sum -c <<<'ff514bfd211e4cf9c7341fbface3735ceca4b7e46de9ff6df7ff92064d8eef83  src/node-runtime/vendor/rmp-serde-1.3.0/src/encode.rs'
mkdir -p work
# Cargo fingerprints path dependencies using the package directory. Keep the
# repository-relative name stable, and leave any existing directory untouched.
scratch="$root/work/pc-field-115"
mkdir -- "$scratch"
trap 'rm -rf -- "$scratch"' EXIT
old="$p/../RE-002-node115-deps-pc-serialize"
trial="$scratch/trial"
mkdir -p "$trial/src" "$scratch/cargo-home"
export CARGO_HOME="$scratch/cargo-home" CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-4}"
cp "$old"/{Cargo.toml,Cargo.lock} "$trial"
cp -R "$old/jem" "$trial/"
cp "$old/src/main.rs" "$trial/src/"
cp "$p/lib.rs" "$trial/src/"
ln -s "$p/../RE-002-i3929-sysroot-btree-fromiter-census" "$scratch/"
cp -R "$root/src/node-runtime/vendor/rmp-serde-1.3.0" "$scratch/rmp-serde"
python3 - "$scratch" <<'PY'
from pathlib import Path
import sys
scratch = Path(sys.argv[1])
manifest = scratch / 'trial/Cargo.toml'
original = '../../../src/node-runtime/vendor/rmp-serde-1.3.0'
if manifest.read_text().count(original) != 1:
    raise ValueError('unexpected rmp-serde patch source')
manifest.write_text(manifest.read_text().replace(original, '../rmp-serde'))
PY
build() {
    local name=$1
    export CARGO_INCREMENTAL=0
    local cargo_args=(--offline --locked --manifest-path "$trial/Cargo.toml")
    CARGO_TARGET_DIR="$scratch/$name/test" cargo +1.95.0 test "${cargo_args[@]}" \
        >"$scratch/$name.log" 2>&1 || { tail -40 "$scratch/$name.log" >&2; return 1; }
    CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 CARGO_TARGET_DIR="$scratch/$name/u16" \
        RUSTFLAGS="-C save-temps" cargo +1.95.0 build --release "${cargo_args[@]}" \
        >>"$scratch/$name.log" 2>&1 || {
        tail -50 "$scratch/$name.log" >&2
        return 1
    }
    grep -m1 'test result: ok. 3 passed' "$scratch/$name.log"
}
if [[ ${1:-} == --with-control ]]; then
    build original
    python3 -B "$p/compare.py" --control "$scratch/original"
    shift
fi
# Separate inlining experiment on a disposable copy of the MIT source.
python3 - "$scratch/rmp-serde/src/encode.rs" <<'PY'
from pathlib import Path
import sys
f = Path(sys.argv[1])
key = '    fn serialize_u64(self, v: u64) -> Result<Self::Ok, Self::Error> {'
text = f.read_text()
if text.count(key) != 1:
    raise ValueError('unexpected unsigned writer')
f.write_text(text.replace(key, '    #[inline]\n' + key))
PY
build inline
python3 -B "$p/compare.py" "${1:---rebuild}" "$scratch/inline"
