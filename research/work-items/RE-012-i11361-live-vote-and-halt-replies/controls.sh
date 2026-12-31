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
        halted_market vote_replies the_replies_list a_voter_without_stake a_checkpoint_shows 2>&1) || true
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

V=http_server/vote_replies.rs
ROWS='let mut rows = votes.into_iter().flat_map(L1Votes::rows).map(row).collect::<Read<Vec<_>>>()?;'
WHOLE='let mut all: Vec<_> = votes.into_iter().flat_map(L1Votes::rows).collect();
    all.sort_by_key(|(_, vote)| (vote.expires.days, vote.expires.secs, vote.expires.nanos));
    let mut rows = all.into_iter().map(row).collect::<Read<Vec<_>>>()?;'
VOTERS='vote.round.as_ref().map(|round| round.validators.clone())'
fault "the tracker is not read" http_server.rs 'votes_json(eng.l1_votes())' 'votes_json(eng.l1_votes().filter(|_| false))'
fault "the templates are not read" http_server.rs 'templates_json(eng.outcomes())' 'templates_json(eng.outcomes().filter(|_| false))'
fault "the signers are listed" $V "$VOTERS" 'vote.round.as_ref().map(|round| round.signers.clone())'
fault "no round is an empty list" $V "$VOTERS" 'Some(vote.round.as_ref().map(|round| round.validators.clone()).unwrap_or_default())'
fault "quorumReached is that of the round" $V 'quorum_reached: vote.finished' \
    'quorum_reached: vote.round.as_ref().is_some_and(|round| !round.pending)'
fault "the votes are not sorted" $V 'rows.sort_by_key(|row| row.expire_time);' 'rows.shrink_to_fit();'
fault "the votes are sorted by the whole time" $V "$ROWS" "$WHOLE"
fault "equal times are in the opposite order of the keys" l1_votes.rs 'self.tracker.tracked.iter()
    }' 'self.tracker.tracked.iter().rev()
    }'
fault "a time before 1970 has no sign" $V 'u64::try_from(millis).unwrap_or(0)' 'millis.unsigned_abs()'
fault "the nanoseconds are rounded" $V 'at.nanos / 1_000_000)' '(at.nanos + 500_000) / 1_000_000)'
fault "the name and the description change places" $V 'name_and_description: (name, description)' \
    'name_and_description: (description, name)'
fault "two keyword hints change places" $V 'Hint::DateTime, Hint::Date,' 'Hint::Date, Hint::DateTime,'
fault "two permissions change places" $V 'Permission::SettleOutcome,
        Permission::SettleQuestion,' 'Permission::SettleQuestion,
        Permission::SettleOutcome,'
exit $STATUS
