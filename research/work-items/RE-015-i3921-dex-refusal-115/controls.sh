#!/bin/bash
# Source faults in the info-api DEX refusal: each must fail dex_refusal_115.
# Restores the file after each one. Run from the repository root.
set -u
T="env CARGO_TARGET_DIR=work/target cargo +1.95.0 test --offline --locked --manifest-path src/info-api/Cargo.toml --test dex_refusal_115"
mkdir -p work
fault() {
    cp "$1" work/control.orig
    python3 - "$1" "$2" "$3" <<'PY'
import sys
path, old, new = sys.argv[1], sys.argv[2].encode().decode("unicode_escape"), sys.argv[3]
s = open(path).read()
assert s.count(old) == 1, old
open(path, "w").write(s.replace(old, new))
PY
}
check() {
    if $T 2>&1 | grep -q "test result: FAILED"; then echo "control $2: rejected"; else echo "control $2: SURVIVED"; fi
    cp work/control.orig "$1"
}
H=src/info-api/src/handler.rs
# The error reply carries a message instead of the node's null.
fault $H 'pub const SERVICE_ERROR_BODY: &str = "null";' 'pub const SERVICE_ERROR_BODY: &str = "{}";'
check $H error-body
# Refused names answered 200 with the main DEX (the behaviour before this change).
fault $H '        || (!dex.is_empty() && !perp_dexs.iter().any(|name| !name.is_empty() && name == dex))' '        && (!dex.is_empty() && !perp_dexs.iter().any(|name| !name.is_empty() && name == dex))'
check $H no-lookup-refusal
# Prefix match instead of exact bytes (0x446afd2 compares the length first).
fault $H '!name.is_empty() && name == dex' '!name.is_empty() && name.starts_with(dex)'
check $H prefix-match
# Bound off by one (0x297bb6e: cmp $0x65; jb).
fault $H 'pub const MAX_DEX_NAME_LEN: usize = 100;' 'pub const MAX_DEX_NAME_LEN: usize = 101;'
check $H bound
# clearinghouseState skips the refusal.
fault $H '                if dex_name_refused(&self.snapshot.perp_dexs, &dex) {\n                    return InfoHttpResponse::service_error();\n                }\n                let summary = self' '                let summary = self'
check $H clearinghouse-unrefused
git diff --stat -- $H
echo controls done
