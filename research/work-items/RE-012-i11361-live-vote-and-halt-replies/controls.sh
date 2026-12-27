#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Source faults in hl-node, one at a time. Each must build and fail a test of this packet.
# Run from the repository root. The changed file is put back also when the script is stopped.
set -eu
H=src/hl-node/src
SAVED=$(mktemp)
FILE=
restore() {
    if [ -n "$FILE" ]; then
        cp "$SAVED" "$FILE"
        touch "$FILE"
        FILE=
    fi
}
trap 'restore; rm -f "$SAVED"' EXIT
trap 'exit 130' INT TERM
STATUS=0
fault() {
    cp "$H/$2" "$SAVED"
    FILE="$H/$2"
    python3 - "$FILE" "$3" "$4" <<'PY'
import sys
name, old, new = sys.argv[1:]
text = open(name).read()
assert text.count(old) == 1, old
open(name, "w").write(text.replace(old, new))
PY
    log=$(cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --lib -- \
        halted_market vote_replies the_replies_list a_checkpoint_shows 2>&1) || true
    restore
    case "$log" in
        *"test result: FAILED"*) echo "$1: rejected by $(grep -c '^test .* FAILED$' <<<"$log") tests" ;;
        *"test result: ok"*) echo "$1: NOT NOTICED"; STATUS=1 ;;
        *) echo "$1: did not build"; STATUS=1 ;;
    esac
}

M='is_delisted: perps.halted.contains(&asset),'
fault "no market of Main is delisted" http_server.rs "$M" 'is_delisted: asset > u64::MAX - 1,'
fault "the market after the halted one is delisted" http_server.rs "$M" 'is_delisted: perps.halted.contains(&(asset + 1)),'
fault "the markets that are not halted are delisted" http_server.rs "$M" 'is_delisted: !perps.halted.contains(&asset),'
exit $STATUS
