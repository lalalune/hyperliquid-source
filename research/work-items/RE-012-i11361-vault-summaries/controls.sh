#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Three faults in the hl-node vaultSummaries cache; each must fail the tests.
# Run from the repository root. Each fault is undone afterwards.
set -u
T="env CARGO_TARGET_DIR=work/target cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml --lib vault_summaries"
H=src/hl-node/src/http_server.rs
fault() {
    local file=$1 from=$2 to=$3 name=$4
    cp "$file" "$file.orig" || exit 2
    python3 - "$file" "$from" "$to" <<'PY' || { mv "$file.orig" "$file"; exit 2; }
import sys
path, old, new = sys.argv[1:]
text = open(path).read()
assert text.count(old) == 1, old
open(path, "w").write(text.replace(old, new))
PY
    if $T >/dev/null 2>&1; then echo "control $name: NOT rejected"; status=1; else echo "control $name: rejected"; fi
    mv "$file.orig" "$file"
    # The restored file is older than the faulty build; make cargo rebuild it.
    touch "$file"
}
status=0
fault "$H" "if cached != engine.vault_count() {" "if true {" "rebuild on every request"
fault "$H" "creation_cutoff((self.now_ms)())" "(self.now_ms)()" "no two-hour window"
fault "$H" "Err((count, _)) => *count," "Err(_) => usize::MAX," "refused build retried at the same count"
exit $status
