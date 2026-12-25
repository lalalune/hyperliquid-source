#!/usr/bin/env bash
# From repository root, using the pinned original crate. All writes except the
# isolated test crate are Cargo build products under the chosen target directory.
set -euo pipefail
export CARGO_BUILD_JOBS=1
packet=$(cd "$(dirname "$0")" && pwd)
source_root=$(cd "$packet/../../.." && pwd)
test_name=lifecycle_tree_cap_115
target=${CARGO_TARGET_DIR:-"$PWD/work/RE-008-i3928-pair23-A-staking-behavior"}
mkdir -p "$target"
export CARGO_TARGET_DIR=$(cd "$target" && pwd)
tmp=$(mktemp -d "$CARGO_TARGET_DIR/lifecycle.XXXXXXXX")
trap 'rm -rf "$tmp"' EXIT
echo 'RE-008-i3928-pair23-A-staking-behavior'
echo 'Linux x86-64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
rustc +1.95.0 -Vv
cargo +1.95.0 -V
python3 -V
python3 -B "$packet/emulate.py"

crate="$tmp/src/node115-staking"
mkdir -p "$crate/tests" "$tmp/research/work-items"
cp -R src/node115-staking/{Cargo.toml,Cargo.lock,src} "$crate"
cp "$source_root/src/node115-staking/tests/$test_name.rs" "$crate/tests"
ln -s "$packet" "$tmp/research/work-items/$(basename "$packet")"
python3 - "$crate" <<'PY'
import pathlib
import sys
import tomllib

crate = pathlib.Path(sys.argv[1])
manifest = tomllib.loads((crate / "Cargo.toml").read_text())
for dep in manifest["dependencies"].values():
    path = pathlib.Path(dep["path"])
    assert len(path.parts) == 2 and path.parts[0] == ".."
    (crate / path).symlink_to((pathlib.Path("src/node115-staking") / path).resolve())
PY

run_case() {
    cargo +1.95.0 test --offline --locked --quiet --manifest-path "$crate/Cargo.toml" --test "$test_name"
}

mutant() {
    python3 - "$crate/src/validator_lifecycle.rs" "$2" "$3" <<'PY'
import pathlib
import sys

source = pathlib.Path("src/node115-staking/src/validator_lifecycle.rs").read_text()
dest, a, b = sys.argv[1:]
assert source.count(a) == 1
pathlib.Path(dest).write_text(source.replace(a, b))
PY
    if run_case > "$tmp/failure" 2>&1; then
        echo "Mutant $1 unexpectedly survived"
        exit 1
    fi
    if ! grep -Fq "$4" "$tmp/failure"; then
        cat "$tmp/failure"
        exit 1
    fi
    echo "$1 rejected at $4"
}

run_case
mutant inclusive_cap 'self.validators.len() >= MAX_REGISTERED_VALIDATORS' \
    'self.validators.len() > MAX_REGISTERED_VALIDATORS' 'cap tag'
mutant skip_active_removal 'live.remove_active_stake(&owner);' \
    'let _ = &owner;' 'remove_first active'
mutant stale_registration_time 'last_signer_or_ip_change: JailingTime::new(719_163, 0, 0),' \
    'last_signer_or_ip_change: now,' 'full_root_split lifecycle poststate'
cp src/node115-staking/src/validator_lifecycle.rs "$crate/src/"
run_case
