#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Nine faults in the Rust code; each must fail a test. Run from the repository root.
set -u
T="env CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_TARGET_DIR=work/target cargo test --offline --locked -j 4 --manifest-path src/hl-node/Cargo.toml"
UNIT="--lib evm_request_tests" HTTP="--test evm_request_limits"
fault() {
    local tests=$1 file=$2 from=$3 to=$4 name=$5
    cp "$file" "$file.orig" || exit 2
    python3 - "$file" "$from" "$to" <<'PY' || { mv "$file.orig" "$file"; exit 2; }
import sys
path, old, new = sys.argv[1:]
text = open(path).read()
assert old in text, old
open(path, "w").write(text.replace(old, new, 1))
PY
    # A fault that does not compile proves nothing.
    if ! $T $tests --no-run >/dev/null 2>&1; then echo "control $name: DOES NOT BUILD"; status=1
    elif $T $tests >/dev/null 2>&1; then echo "control $name: NOT rejected"; status=1
    else echo "control $name: rejected"; fi
    mv "$file.orig" "$file"
    touch "$file"
}
status=0
SERVER=src/hl-node/src/http_server.rs INFO=src/hl-node/src/info_request.rs
fault "$UNIT" $SERVER 'replies.len() + reply.len() + 1 > MAX' 'replies.len() + reply.len() + 1 >= MAX' "a batch reply of the limit refused"
fault "$UNIT" $SERVER 'if reply.len() <= MAX_RESPONSE_BYTES' 'if reply.len() < MAX_RESPONSE_BYTES' "a reply of the limit refused"
fault "$UNIT" $SERVER 'let reply = if body.first() !=' 'let reply = if body.trim_ascii_start().first() !=' "a batch after a space"
fault "$UNIT" $SERVER '        Some(&[id]) => fields.push((b"id".to_vec(), id)),
' '' "no ID from an array of one"
fault "$UNIT" $SERVER '.zip([version, id, method, params])' '.zip([version, method, id, params])' "another order of the members"
fault "$UNIT" $SERVER '_ => serde_json::to_string(&json_string(raw)?).ok(),' '_ => json_string(raw).map(|_| String::from_utf8(raw.to_vec()).unwrap()),' "the ID as it arrived"
fault "$HTTP" $SERVER 'if length > MAX_HTTP_BODY_BYTES' 'if length >= MAX_HTTP_BODY_BYTES' "a body of the limit refused"
fault "$HTTP" $SERVER '        std::str::from_utf8(body).map_err(Rejection::EvmBodyNotUtf8)?;
' '' "no check of UTF-8"
fault "$HTTP" $INFO '    if content_type.is_some_and(is_json) { Rejection::BodyTooLarge } else { Rejection::ContentType }' '    let _ = content_type;
    Rejection::BodyTooLarge' "the size before the type"
exit $status
