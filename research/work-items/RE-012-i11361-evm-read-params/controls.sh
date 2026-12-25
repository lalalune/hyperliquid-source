#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Six faults in the Rust code; each must fail the test. Run from the repository root.
set -u
T="env CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_TARGET_DIR=work/target cargo test --offline --locked -j 4 --manifest-path src/hl-node/Cargo.toml --lib read_params"
fault() {
    local file=$1 from=$2 to=$3 name=$4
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
P=src/hl-node/src/http_server/state_params.rs
fault $P 'Ok((params.next::<BlockNumber>()?.0, params.next()?))' 'Ok((params.next::<BlockNumber>()?.0, params.read()?.unwrap_or(false)))' "a full that may be left out"
fault $P 'Ok(Some(_)) => Err(length(N + 1))' 'Ok(None) => Ok(Bytes(bytes)),
                    Ok(Some(_)) => Err(length(N + 1)),
                    Err(error) if N == 32 => Err(error)' "an element after the hash that is checked"
fault $P 'if text.len() == 66' 'if text.len() == 64' "a hash without 0x in a block"
fault $P 'strip_prefix("0x") {' 'strip_prefix("0X") {' "an index with 0X"
fault $P '(text.parse(), "numeric index")' '(usize::from_str_radix(text, 16), "numeric index")' "a decimal index in base 16"
fault $P '        block_id: Block,' '        #[serde(rename = "blockId")]
        block_id: Block,' "only blockId"
exit $status
