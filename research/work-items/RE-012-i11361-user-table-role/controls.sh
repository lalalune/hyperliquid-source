#!/bin/bash
# Source faults: each must fail a test. Run from the repository root.
set -eu
D=src/hl-node/src
check() {
    cp "$D/$2" "$D/$2.orig"
    python3 - "$D/$2" "$3" "$4" <<'PY'
import sys
name, old, new = sys.argv[1:]
text = open(name).read()
assert text.count(old) == 1, old
open(name, "w").write(text.replace(old, new))
PY
    log=$(cargo test --offline --locked --no-fail-fast --manifest-path src/hl-node/Cargo.toml --lib --test activation_fee --test agents -- role cum_ledger a_send_makes an_agent_cancels 2>&1) || true
    mv "$D/$2.orig" "$D/$2"
    touch "$D/$2"
    case "$log" in
        *"test result: FAILED"*) echo "$1: rejected" ;;
        *"test result: ok"*) echo "$1: NOT NOTICED" ;;
        *) echo "$1: did not build" ;;
    esac
}
check "a move of 0 cents leaves no row" cum_ledger.rs '    let counter = claims.values.entry(user).or_default();' '    if cents == 0 { return; }
    let counter = claims.values.entry(user).or_default();'
check "a token without a price leaves no row" cum_ledger.rs 'add(claims, user, 0);' ''
check "charged actions do not count" cum_ledger.rs ' || replay.has_usage(user)' ''
check "missing also with an old file" cum_ledger.rs '(row || self.rows)' '(row || self.kept || !self.rows)'
check "the mark is not stored" ledgers.rs 'out.coverage.rows = take::<u16>(input)? == 1;' 'out.coverage.rows = take::<u16>(input)? == 2;'
check "a validator is missing" engine.rs '|| self.ledgers.l1_validators.mentions(address)' ''
check "a user with a balance is missing" engine.rs 'perps.balances.contains_key(address)
            || spot' 'spot'
check "an unpaid account is no user" engine.rs 'if self.ledgers.l1_validators.unpaid.contains(address)' 'if false'
