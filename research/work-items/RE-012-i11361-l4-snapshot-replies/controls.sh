#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Five faults in hl-node; each must fail the file test. Run from the repository root.
set -u
T="env CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_TARGET_DIR=work/target cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml --test l4_snapshot_files"
fault() {
    local file=src/hl-node/src/l4_snapshot.rs from=$1 to=$2 name=$3
    cp "$file" "$file.orig" || exit 2
    python3 - "$file" "$from" "$to" <<'PY' || { mv "$file.orig" "$file"; exit 2; }
import sys
path, old, new = sys.argv[1:]
text = open(path).read()
assert old in text, old
open(path, "w").write(text.replace(old, new, 1))
PY
    # A fault that does not compile proves nothing.
    if ! $T --no-run >/dev/null 2>&1; then echo "control $name: DOES NOT BUILD"; status=1
    elif $T >/dev/null 2>&1; then echo "control $name: NOT rejected"; status=1
    else echo "control $name: rejected"; fi
    mv "$file.orig" "$file"
    touch "$file"
}
status=0
fault "rmp_serde::to_vec_named(&file)" "rmp_serde::to_vec(&file)" "MessagePack structs as arrays"
fault "book.order_priority(resting.oid)" "book.order_priority(resting.oid).filter(|rate| *rate != 0)" "a rate of 0 is null"
fault 'include_height.then(|| engine.latest_height())' 'None::<u64>.filter(|_| include_height)' "the height is missing"
fault '|| !known(name)' '' "an unknown coin is an error"
fault '        eprintln!("fileSnapshot: {path} was not written: {error}");' '        return Err(error.to_string());' "a failed write is an error"
exit $status
