#!/usr/bin/env bash
# From the repository root. The destination must be a new private directory.
set -euo pipefail
packet=$(cd "$(dirname "$0")" && pwd)
export PYTHONDONTWRITEBYTECODE=1 CARGO_NET_OFFLINE=true RUSTUP_AUTO_INSTALL=0
export CARGO_BUILD_JOBS=1 CARGO_INCREMENTAL=0 CARGO_PROFILE_TEST_DEBUG=0
mkdir "$1"
work=$(cd "$1" && pwd)
python3 -B - "$packet" "$work" <<'PY'
from pathlib import Path
import sys
packet, scratch = map(Path, sys.argv[1:])
sys.path.insert(0, str(packet))
from source import check, digest, verify
verify(Path.cwd())
paths = (packet / 'BUILD.sha256').read_text().splitlines()
for line in paths:
    sha, path = line.split('  ')
    check(not Path(path).is_absolute() and '..' not in Path(path).parts, 'input path')
    data = Path(path).read_bytes()
    check(digest(data) == sha, path)
    dest = scratch / path
    dest.parent.mkdir(exist_ok=True, parents=True)
    dest.write_bytes(data)
print('checked build inputs', len(paths))
PY
cd "$work"
export CARGO_TARGET_DIR="$work/target"
rustc +1.95.0 -vV
cargo +1.95.0 -V
rustfmt +1.95.0 --version
ab=src/node115-abci
sources=("$ab/src/state/state_trackers.rs" "$ab/src/state/named_checkpoint_typed/wire.rs")
rustfmt +1.95.0 --edition 2024 --check --config skip_children=true "${sources[@]}" "$ab/tests/reserve_ntl_115.rs"
run_tests() {
    cargo +1.95.0 test --manifest-path "$ab/Cargo.toml" --locked --offline -j1 "$@" -- --test-threads=1
}
tests=(--test named_checkpoint_typed --test state_trackers --test state_vaults --test state_file_extended_inputs_115)
printf '%s\n' 'Original sources, existing integration tests'
patch -R -p1 --fuzz=0 --batch < "$packet/forward.patch"
sha256sum "${sources[@]}"
run_tests "${tests[@]}"
printf '%s\n' 'Original sources, expected type mismatch in new test'
if run_tests --test reserve_ntl_115 >"$work/control.log" 2>&1; then
    echo 'unexpected type acceptance' >&2
    exit 1
else
    code=$?
fi
sed -n '/^error/,$p' "$work/control.log"
test "$code" = 101
test "$(grep -c '^error\[E0308\]' "$work/control.log")" = 2
test "$(grep -c 'expected `UsdcNtl`, found `Ntl`' "$work/control.log")" = 2
printf '%s\n' 'Patched sources, all five integration targets'
patch -p1 --fuzz=0 --batch < "$packet/forward.patch"
sha256sum -c --quiet "$packet/BUILD.sha256"
sha256sum "${sources[@]}"
run_tests "${tests[@]}" --test reserve_ntl_115
