#!/bin/bash
# Source faults in the info-api tokenAnnotation answer: each must fail token_annotation_115.
# Restores the file after each one. Run from the repository root.
set -u
T="env CARGO_TARGET_DIR=work/target cargo +1.95.0 test --offline --locked --manifest-path src/info-api/Cargo.toml --test token_annotation_115"
mkdir -p work
fault() {
    cp "$1" work/control.orig
    python3 - "$1" "$2" "$3" <<'PY'
import sys
path, old, new = sys.argv[1], sys.argv[2].encode().decode("unicode_escape"), sys.argv[3].encode().decode("unicode_escape")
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
# Class not tested (the behaviour before this change).
fault $H '                let annotation = if hidden {' '                let annotation = if false && hidden {'
check $H no-class-test
# Class test inverted (je -> jne at 0x2a40483).
fault $H '                let annotation = if hidden {' '                let annotation = if !hidden {'
check $H class-inverted
# A wide token truncated to its low 32 bits before the class test and lookup.
fault $H '                let hidden = u32::try_from(token)' '                let token = token as u32 as u64;\n                let hidden = u32::try_from(token)'
check $H wide-token-truncated
# tokenConciseAnnotations lists hidden tokens.
fault $H "                        .filter(|(tok, _)| !self.snapshot.hidden_tokens.contains(tok))\n" ''
check $H concise-unfiltered
git diff --stat -- $H
echo controls done
