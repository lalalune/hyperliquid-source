#!/bin/bash
# Source faults in the info-api perpAnnotation answer: each must fail perp_annotation_115.
# Restores the file after each one. Run from the repository root.
set -u
T="env CARGO_TARGET_DIR=work/target cargo +1.95.0 test --offline --locked --manifest-path src/info-api/Cargo.toml --test perp_annotation_115"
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
# Every coin answered (the behaviour before this change).
fault $H '                if perp_coin_refused(&self.snapshot, &coin) {\n                    return InfoHttpResponse::service_error();\n                }\n' ''
check $H no-refusal
# Bound off by one (cmp $0x65 at 0x297bfbf).
fault $H '    if coin.len() > MAX_DEX_NAME_LEN {\n        return true;' '    if coin.len() > MAX_DEX_NAME_LEN + 1 {\n        return true;'
check $H bound
# Split at the last ':' instead of the first (0x43cd290 is a forward search).
fault $H "let dex = coin.split_once(':')" "let dex = coin.rsplit_once(':')"
check $H last-colon
# Coin compared without its DEX prefix (parse_perp compares the whole coin).
fault $H '.is_some_and(|coins| coins.iter().any(|name| name == coin))' '.is_some_and(|coins| coins.iter().any(|name| name.ends_with(coin.split_once(\x27:\x27).map_or(coin, |(_, c)| c))))'
check $H suffix-compare
# Main-DEX coins not checked against the universe.
fault $H '        !snapshot.perp_universe.iter().any(|perp| perp.name == coin)' '        false'
check $H main-unchecked
git diff --stat -- $H
echo controls done
