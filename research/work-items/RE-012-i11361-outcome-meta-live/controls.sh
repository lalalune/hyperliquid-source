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
        outcomes_are_listed the_reply_ a_settled_outcome an_outcome_that_is_gone 2>&1) || true
    restore
    case "$log" in
        *"test result: FAILED"*) echo "$1: rejected by $(grep -c '^test .* FAILED$' <<<"$log") tests" ;;
        *"test result: ok"*) echo "$1: NOT NOTICED"; STATUS=1 ;;
        *) echo "$1: did not build"; STATUS=1 ;;
    esac
}

V=http_server/vote_replies.rs
O=l1_votes/outcomes.rs
fault "the outcomes are not read" http_server.rs 'outcome_meta(eng.outcomes(), market' 'outcome_meta(eng.outcomes().filter(|_| false), market'
fault "the last outcome is the first" $V 'outcomes: outcomes.iter()' 'outcomes: outcomes.iter().rev()'
fault "the last question is the first" $V 'questions: questions.iter()' 'questions: questions.iter().rev()'
fault "a token may have more than one pair" $V 'let [pair] = row.listed[..]' 'let [pair, ..] = row.listed[..]'
fault "the quote tokens may differ" $V 'if other != Some(quote)' 'if other.is_none()'
fault "the first token has its own name" $V 'if token == 0 {' 'if token == usize::MAX {'
fault "a quote token of an outcome has its own name" $V 'if market.outcome_links.contains_key(&token)' \
    'if market.outcome_links.contains_key(&usize::MAX)'
fault "the sides change places" $V 'let [yes, no] = &outcome.sides;' 'let [no, yes] = &outcome.sides;'
fault "the description is the name of an outcome" $V 'name: text(&outcome.name)?' 'name: text(&outcome.description)?'
fault "the description is the name of a question" $V 'name: text(&question.name)?' 'name: text(&question.description)?'
fault "the scale of an outcome is not read" $V 'f64::from_bits(outcome.fee_scale)' '0.0'
fault "the fallback is a named outcome" $V 'named_outcomes: question.remaining.clone()' \
    'named_outcomes: question.remaining.iter().copied().chain([question.fallback]).collect()'
fault "an outcome of a deployer has no venue" $V 'matches!(outcome.owner, Owner::Deployed(_))' 'matches!(outcome.owner, Owner::Unset)'
fault "an unknown outcome of a token is not noticed" $V 'rows.is_some_and(|(outcomes, _)| outcomes.contains_key(&(id as u64)))' 'id < usize::MAX'
fault "a settled outcome is not noticed" $O '(is_whole || count < 2)' '(is_whole || count < 200)'
fault "a settled outcome after the last one is not noticed" $O 'is_whole && self.counters.is_some_and(|counters| counters.next_outcome == count)' 'is_whole'
fault "missing counters are not noticed" $O 'self.counters.is_some_and(|counters|' 'self.counters.is_none_or(|counters|'
fault "an active deployer is not noticed" $V 'deployers.is_some_and(|active| !active.is_empty())' 'deployers.is_some_and(|_| false)'
fault "the active deployers are not read" http_server.rs \
    'deployment.map(|deployment| &deployment.inputs.active_outcome_deployers)' 'None'
exit $STATUS
