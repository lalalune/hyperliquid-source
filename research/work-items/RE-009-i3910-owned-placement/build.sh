#!/usr/bin/env bash
# Run from the repository root. The Rust codegen objects are never executed.
set -euo pipefail
export CARGO_BUILD_JOBS=1 CARGO_NET_OFFLINE=true
export LIBCLANG_PATH="${LIBCLANG_PATH:-/usr/lib/llvm-18/lib}"
here=$(cd "$(dirname "$0")" && pwd)
s=$(realpath -m "${1:-work/owned-placement}")
if [[ -e $s ]]; then
    echo "Provide an unused output path" >&2
    exit 2
fi
mkdir -p "$s/work" "$s/native"
mkdir -p "$s/research/work-items"
for n in RE-009-node115-{owned-dir-lifetime,evm-restore-preflight,core-hub,evm-hub,core-open,evm-open,db-hub-ownership} \
         RE-009-i3910-{owned-open,evm-hub-owners} RE-015-node115-db-hub-dir; do
    cp -R "research/work-items/$n" "$s/research/work-items/"
done
ln -s "$PWD/src" "$s/src"
rustc +1.95.0 -Vv
cargo +1.95.0 -V
cc -v 2>&1 | tail -1
cd "$s"
# The build host lacks these six crate archives. Use the same versions
# vendored by the integrated storage adapter in a private scratch tree.
python3 - <<'PYCODE'
from pathlib import Path
import re, tomllib, subprocess
patches = []
for name in ('jobserver','librocksdb-sys','bzip2-sys','libz-sys','lz4-sys','zstd-sys'):
    folder, = Path('src/node115-db/vendor').glob(name + '-*')
    package = tomllib.loads((folder / 'Cargo.toml').read_text())['package']
    if package['name'] != name:
        raise ValueError(folder)
    patches.append((name,package['version'],folder.absolute()))
for suffix in ('core-open','core-hub','evm-open','evm-hub'):
    p = Path('research/work-items/RE-009-node115-' + suffix)
    lock = (p/'Cargo.lock').read_text()
    for name,version,folder in patches:
        entry = f'name = "{name}"\nversion = "{version}"\n'
        lock,n = re.subn(re.escape(entry) + 'source = [^\n]*\nchecksum = [^\n]*\n', entry, lock)
        if n != 1:
            raise ValueError((p,name))
    (p/'Cargo.lock').write_text(lock)
    with (p/'Cargo.toml').open('a') as handle:
        print('\n[patch.crates-io]',file=handle)
        for name,version,folder in patches:
            print(f'{name} = {{ path = "{folder}" }}',file=handle)
    # The local copy of jobserver has no Windows-only getrandom edge.
    subprocess.run(['cargo', '+1.95.0', 'metadata', '--offline', '--format-version', '1'],
                   cwd=p, stdout=subprocess.DEVNULL, check=True)
    before = tomllib.loads(lock)['package']
    after = tomllib.loads((p/'Cargo.lock').read_text())['package']
    for dep in before:
        if dep['name']=='jobserver':
            dep['dependencies'].remove('getrandom')
    if [dep for dep in before if dep['name'] not in ('getrandom','r-efi')] != after:
        raise ValueError(f'Unexpected graph difference in {p}')
PYCODE
# Preserve the separate open_raw profile and the compiler-wrapper edits of
# the original core-open experiment. Only the candidate is needed here.
sed -e 's/CARGO_BUILD_JOBS=5/CARGO_BUILD_JOBS=1/' -e 's/for units in 2 3;/for units in 2;/' \
   research/work-items/RE-009-i3910-owned-open/build.sh | bash -s a
# These later probes also inspect object sections before native linking.
ar rcs "$s/native/librocksdb.a"
export ROCKSDB_LIB_DIR="$s/native"
export CARGO_TARGET_DIR="$s/work/probes"
export RUSTFLAGS="-C save-temps -C link-arg=-Wl,--unresolved-symbols=ignore-all"
probe() {
    cargo +1.95.0 build --manifest-path "research/work-items/RE-009-node115-$1/Cargo.toml" \
        --bin "$2" --offline --locked --release "${@:3}"
}
RUSTC_WORKSPACE_WRAPPER="$s/research/work-items/RE-009-node115-evm-open/weight.sh" \
    probe evm-open evm-open --config 'profile.release.package.evm-open.codegen-units=8'
RUSTC_WORKSPACE_WRAPPER="$s/research/work-items/RE-009-node115-core-hub/weight.sh" \
    probe core-hub core-hub
probe evm-hub evm-hub
probe owned-dir-lifetime dir-lifetime
cargo +1.95.0 rustc --offline --locked --release \
    --manifest-path research/work-items/RE-009-node115-evm-restore-preflight/Cargo.toml \
    --bin preflight-evm -- -Ccodegen-units=1
export RUSTFLAGS="-C link-arg=-Wl,--emit-relocs"
CC=gcc-13 cargo +1.95.0 build --offline --locked --release \
    --manifest-path research/work-items/RE-009-i3910-evm-hub-owners/Cargo.toml
(cd research/work-items/RE-015-node115-db-hub-dir/harness &&
    cargo +1.95.0 build --offline --locked --release)
python3 -B "$here/compiler.py" "$s" "$s/objects.json"
# The earlier loop compiled the unmodified, local BUILD_MODE static.
# For the ArcInner destructor, put initialization beside the shared
# registry, following the existing function in db-hub-ownership/open.rs.
src=research/work-items/RE-009-node115-owned-dir-lifetime
alt=research/work-items/owner-alt
mkdir "$alt"
cp "$src"/{owner.rs,registry.rs,Cargo.toml,Cargo.lock} "$alt/"
sed -i 's|../../../src/node115-db/src/owned_db_home/directory.rs|directory.rs|' "$alt/owner.rs"
sed -e '/^static BUILD_MODE/,$d' -e 's/let _ = \&\*BUILD_MODE;/dir_lifetime::initialize_build_mode();/' \
    -e 's/{Arc, LazyLock}/Arc/' src/node115-db/src/owned_db_home/directory.rs >"$alt/directory.rs"
cat >>"$alt/registry.rs" <<'RS'
use std::sync::LazyLock;
static BUILD_MODE: LazyLock<String> = LazyLock::new(|| build_mode::build_mode(std::env::args()));
pub fn initialize_build_mode() { let _ = &*BUILD_MODE; }
RS
export RUSTFLAGS="-C save-temps -C link-arg=-Wl,--unresolved-symbols=ignore-all"
cargo +1.95.0 rustc --manifest-path "$alt/Cargo.toml" --bin dir-lifetime \
    --release --locked --offline -- -Ccodegen-units=2
python3 -B "$here/compiler.py" --outer-drop "$s" "$s/objects.json"
sha256sum <"$s/objects.json"
