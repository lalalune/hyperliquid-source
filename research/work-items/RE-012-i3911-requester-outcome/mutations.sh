#!/bin/bash
# RE-012 #3911: each mutation must build and fail the requester-outcome test.
# Run from the repository root. Restores every file it touches.
set -u
F=src/net-utils/src/tcp/peer_response.rs
V=research/work-items/RE-012-i3911-requester-outcome/vectors.tsv
export CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-work/requester-outcome-mut}
run() {
    cargo +1.95.0 test -q --offline --locked --manifest-path src/net-utils/Cargo.toml \
        --features peer-response --lib requester_outcome >/dev/null 2>&1
}
mutate() {  # name file python-expression
    cp "$2" "$2.orig"
    python3 - "$2" "$3" <<'PY'
import sys
p, (old, new) = sys.argv[1], sys.argv[2].split('=>', 1)
s = open(p).read()
assert s.count(old) == 1, old
open(p, 'w').write(s.replace(old, new))
PY
    if run; then echo "$1 SURVIVED"; else echo "$1 killed"; fi
    mv "$2.orig" "$2"
    touch "$2"  # cargo compares mtimes; the restored copy is older than the last build
}
run && echo "baseline passes" || { echo "baseline fails"; exit 1; }
mutate error_is_response "$F" 'Some(Err(_)) | None => Err(NoPeerResponse),=>None => Err(NoPeerResponse), Some(Err(_)) => Ok(vec![]),'
mutate empty_is_response "$F" 'Some(Err(_)) | None => Err(NoPeerResponse),=>Some(Err(_)) => Err(NoPeerResponse), None => Ok(vec![]),'
mutate first_hash "$F" 'last: items.last().map(|item| &item.hash),=>last: items.first().map(|item| &item.hash),'
mutate empty_len_one "$F" '            len: items.len(),=>            len: items.len().max(1),'
mutate vector_flag "$V" 'response_len3	0x5a7a48f	response:3	0x2e	1	3	item2=>response_len3	0x5a7a48f	response:3	0x2e	1	3	item1'
mutate vector_error_tag "$V" 'select_err_0x13	0x5a7a516	error:0x13	0x12=>select_err_0x13	0x5a7a516	error:0x13	0x13'
run && echo "restored passes" || echo "restored FAILS"
