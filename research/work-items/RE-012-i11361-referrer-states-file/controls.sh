#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Six faults in hl-node; each must fail the file tests. Run from the repository root.
set -u
T="env CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_TARGET_DIR=work/target cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml --lib referrer_states"
fault() {
    local file=src/hl-node/src/engine/referrer_states.rs from=$1 to=$2 name=$3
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
fault 'decimal(cell.primary_paid as f64 / unit)' 'decimal(cell.credit as f64 / unit)' "the credit as the referrer's fees"
fault 'b.total_cmp(a)' 'a.total_cmp(b)' "the smallest fees first"
fault '                    continue;' '' "a user without a fee row is listed"
fault '&record.history {' 'record.history.iter().take(10) {' "only ten users of a code"
fault 'ms.max(0) as u64' 'ms.unsigned_abs()' "a time before 1970"
fault 'publish(self, &bytes, path);' 'write(path, &bytes)?;' "a failed write is an error"
exit $status
