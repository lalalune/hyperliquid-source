#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# One fault at a time in the Rust source; each must fail the tests. Run from the repository root.
set -u
export CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-work/target}"
T="cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml --lib"
R=src/hl-node/src/engine/read_precompiles.rs
E=src/hl-node/src/engine.rs
C=src/hl-node/src/clearinghouse_state.rs
fault() {
    local name=$1 file=$2 from=$3 to=$4
    cp "$file" "$file.orig" || exit 2
    python3 - "$file" "$from" "$to" <<'PY' || { mv "$file.orig" "$file"; exit 2; }
import sys
path, old, new = sys.argv[1:]
text = open(path).read()
assert text.count(old) == 1, old
open(path, "w").write(text.replace(old, new))
PY
    # A fault that does not compile proves nothing.
    if ! $T --no-run >/dev/null 2>&1; then echo "$name: DOES NOT BUILD"; status=1
    elif $T -- node_state_reads refused_evm_block what_the_target_stops_at >/dev/null 2>&1; then echo "$name: NOT rejected"; status=1
    else echo "$name: rejected"; fi
    mv "$file.orig" "$file"
    touch "$file"
}
status=0
fault "0x0804: wei and time swapped" $R "words([wei, until])" "words([until, wei])"
fault "0x0804: no offset of the array" $R "words([0x20, rows.len() as u64])" "words([rows.len() as u64])"
fault "0x0804: seconds" src/hl-node/src/delegation.rs "(seconds * 1000 + i64::from(time.nanos / 1_000_000)).max(0)" "seconds.max(0)"
fault "0x0804: times before 1970" src/hl-node/src/delegation.rs "/ 1_000_000)).max(0) as u64" "/ 1_000_000)) as u64"
fault "0x0810: the other way round" $R "words([exists.into()])" "words([u64::from(!exists)])"
fault "0x0810: a new sub-account is unknown" $E "if self.ledgers.started.is_none() && self.ledgers.sub_accounts.owner(address).is_some()" "if false"
fault "0x0810: so is that of a state file" $E "if self.ledgers.started.is_none() && self" "if self"
fault "0x0810: a vault has no row" $E "|| self.ledgers.vaults.get(address).is_some()" ""
fault "0x0810: an agent has no row" $E "|| self.agent_owner(address).is_some()" ""
fault "0x0810: no recorded row is no row" $E "false => (!self.ledgers.perps.markets.is_empty() && !self.is_mentioned(address, evm)).then_some(false)" "false => Some(false)"
fault "0x0810: a spot volume names nobody" $E "|| spot_trades.volumes.contains_key(address)" ""
fault "0x0810: a perp volume names nobody" $E "|| perps.trading.as_ref().is_some_and(|trading| trading.volume(address) != 0)" ""
fault "0x0810: a perp position names nobody" $E "|| perps.trading.as_ref().is_some_and(|trading| trading.positions_of(address).next().is_some())" ""
fault "0x0810: the days of a spot trader name nobody" $E "|| spot_trades.days.range((*address, 0)..=(*address, u32::MAX)).next().is_some()" ""
fault "0x0810: a resting order names nobody" $E "|| !books.open_orders_for_user(address).is_empty()" ""
fault "0x0810: a trigger order names nobody" $E "|| !triggers.orders_for_user(address).is_empty()" ""
fault "0x0810: a TWAP names nobody" $E "|| twaps.meta.range((*address, 0)..=(*address, u64::MAX)).next().is_some()" ""
fault "a state file has balances and stakes" $R "if engine.started().is_some() && " "if false && "
fault "0x0801: a node without tokens has no such token" $R "if spot.tokens.is_empty() {" "if false {"
fault "0x0801: no hold of resting orders" $R "[row.total, row.hold, row.entry_ntl]" "[row.total, 0, row.entry_ntl]"
fault "mark and oracle swapped" $R "words([a.mark_px])" "words([a.oracle_px])"
fault "the DEX of an asset ignored" $R "self.dex(number / ASSETS_PER_DEX)" "self.dex(0 * (number / ASSETS_PER_DEX))"
fault "0x080a: leverage and flag swapped" $R "leverage.into(), isolated, length]" "isolated, leverage.into(), length]"
fault "0x080a: no padding of the name" $R "out.resize(out.len().next_multiple_of(32), 0);" ""
fault "0x0800: size and entry value swapped" $R "[signed(size), words([entry_value])," "[words([entry_value]), signed(size),"
fault "0x0800: raw USD of a cross position" $R "if isolated { isolated_balance } else { 0 }" "isolated_balance"
fault "0x0800: raw USD below 0 without its sign" $R "words([entry_value]), signed(raw_usd)," "words([entry_value]), words([raw_usd as u64]),"
fault "0x0800: a default leverage above 20" $R "leverage.min(MAX_DEFAULT_LEVERAGE)" "leverage"
fault "0x0800: a chosen leverage without a position ignored" $R "(perps.leverage(user, number as u32), perps" "(perps.leverage(user, number as u32).filter(|_| perps.held(user, number).is_some()), perps"
fault "a table without tiers has no leverage" $R "first.unwrap_or(MAX_WITHOUT_TIERS)" "first.unwrap_or(0)"
fault "0x0803: a price beyond 63 bits is 0" $C "check_marks(ledger, user, |choice| choice.is_cross)?;" ""
fault "0x0803: the price of an isolated position counts" $C "check_marks(ledger, user, |choice| choice.is_cross)?;" "check_marks(ledger, user, |_| true)?;"
fault "0x080f: the price of a record of size 0 does not count" $C $'check_marks(ledger, user, |_| true)?;\n    let (cash, rows) = holdings(ledger, user)?;\n    // The margin' $'let (cash, rows) = holdings(ledger, user)?;\n    // The margin'
fault "clearinghouseState: neither does it there" $C $'check_marks(ledger, user, |_| true)?;\n    let (cash, rows) = holdings(ledger, user)?;\n\n' $'let (cash, rows) = holdings(ledger, user)?;\n\n'
fault "0x080f: no isolated positions" $C "Totals::new(cash, rows.iter(), MarginRequirement::Initial, &MarginTableStore::new())" "Totals::new(cash, rows.iter().filter(|row| row.choice.is_cross), MarginRequirement::Initial, &MarginTableStore::new())"
fault "0x080f: a value below 0 without its sign" $R "signed(value), words([margin, notional])" "words([value as u64, margin, notional])"
fault "0x080f: a missing DEX is empty" $R 'None => return self.no_such("Invalid perp DEX".into()),' 'None => (0, 0, 0, 0),'
fault "a block without reads" $E "rows, pools, Some(&reads)," "rows, pools, None,"
fault "a block with the height of the L1 block before" $E "in_block(node, l1_height, before)" "in_block(node, node.latest_height(), before)"
fault "a block goes on without an answer" $E "if unanswered {" "if false {"
fault "a block forgets the accounts of the EVM" $R "engine.has_user_row(&user(), self.evm)" "engine.has_user_row(&user(), engine.evm_state())"
fault "the EVM is lost after an error of the builder" $E $'self.ledgers.evm = state;\n        let (output, ran) = built?;' $'let (output, ran) = built?;\n        self.ledgers.evm = state;'
exit $status
