#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Change one place of the Rust sources at a time. The tests of the packet have to fail each time.

  python3 -B mutants.py    # CARGO_TARGET_DIR and the build variables as for the tests

The sources are written back after each change, also after an error.
"""
import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
# The rows of results.tsv, and the signed blocks with their restarts and replies.
ROWS, BLOCKS = ["--lib", "--", "reserve_weight"], ["--test", "reserve_request_weight"]
ARM, ACTIONS = "block_actions/reserve_weight.rs", "block_actions.rs"
EDITS = [
    (ROWS, ARM, "if weight >= LIMIT", "if weight > LIMIT", "the weight may be the limit"),
    (ROWS, ARM, "let user = beneficiary.unwrap_or(payer);", "let user = payer;", "the signer always gets the weight"),
    (ROWS, ARM, "None => return Err(\"whether #115 has a row for the user of this weight is not known\".into()),", "None => {}",
     "a row that is not known is taken for one"),
    (ROWS, ARM, ".filter(|&row| row || !has_account)", "", "a user with an account and no row gets 0x36"),
    (ROWS, ARM, "state.has_account(user)?", "state.has_account(user)? || state.staking.withdrawals.user_balances.contains_key(user)",
     "a user with stake and no row refuses the block"),
    (ROWS, ARM, "state.sub_accounts.owner(user).is_some() || ", "", "a sub-account of an older ledger has no row"),
    (ROWS, ARM, " || state.l1_validators.unpaid.contains(user)", "", "a marked account has no row"),
    (ROWS, ARM, "ActionResult::Rejected(action_dispatch::checks::MISSING_USER)", "ActionResult::Rejected(if usd::withdrawable("
     "main_dex(&mut state.venue.ex)?, payer)? == 0 { TAG_NOT_ENOUGH } else { action_dispatch::checks::MISSING_USER })",
     "the balance comes before the row"),
    (ROWS, ARM, "const COST: u64 = 500;", "const COST: u64 = 501;", "a request costs 501"),
    (ROWS, ARM, ".filter(|&cost| cost < LIMIT)", "", "the cost has no limit"),
    (ROWS, ARM, "usd::withdrawable(house, payer)? < cost", "usd::withdrawable(house, payer)? <= cost", "just the cost is not enough"),
    (ROWS, ARM, "usd::withdrawable(house, payer)?", "usd::withdrawable(house, user)?", "the balance is that of the other user"),
    (ROWS, ARM, "accounts.entry(payer)", "accounts.entry(user)", "the other user pays"),
    (ROWS, ARM, "    state.venue.post_fee(cost)?;\n", "", "nobody gets the fee"),
    (ROWS, ARM, "    state.venue.post_fee(cost)?;\n", "    if cost != 0 {\n        state.venue.post_fee(cost)?;\n    }\n",
     "a cost of 0 makes no accounts"),
    (ROWS, ARM, "state.replay.reserve(user, weight);", "state.replay.reserve(payer, weight);", "the signer gets the weight of the other"),
    (ROWS, ARM, "state.replay.reserve(user, weight);", "state.replay.reserve(user, cost as u64);", "the reserve grows by the cost"),
    (ROWS, ACTIONS, "*row = row.saturating_add(weight);", "*row = row.wrapping_add(weight);", "the reserve wraps"),
    (ROWS, "ledgers.rs", "            sections.push(reserved);\n", "", "the reserve is not stored"),
    (ROWS, "ledgers.rs", "            sections.push(self.l1_to_evm.as_ref().map_or_else(|| L1ToEvm::default().encode_failed(), L1ToEvm::encode_failed));\n            sections.push(reserved);\n",
     "            sections.push(reserved);\n            sections.push(self.l1_to_evm.as_ref().map_or_else(|| L1ToEvm::default().encode_failed(), L1ToEvm::encode_failed));\n",
     "the reserve is not the last section"),
    (ROWS, "ledgers.rs", "            sections.push(self.l1_to_evm.as_ref().map_or_else(|| L1ToEvm::default().encode_failed(), L1ToEvm::encode_failed));\n",
     "            if let Some(state) = self.l1_to_evm.as_ref().filter(|s| !s.failed.is_empty()) {\n"
     "                sections.push(state.encode_failed());\n            }\n",
     "no failed transfers is no section, also before a reserve"),
    (ROWS, "ledgers.rs", "            if !none.failed.is_empty() {\n", "            if false {\n",
     "failed transfers without a state are dropped"),
    (ROWS, "state_start.rs", "        out.replay.reserve(user.0, row.r);\n", "", "a state file gives no reserve"),
    (BLOCKS, ACTIONS, "            self.reserve(user.0, row.r);\n", "", "neither do loaded rows"),
    (BLOCKS, "engine.rs", "replay.reserved(user))", "0)", "the reply has no reserve"),
    (BLOCKS, "engine.rs", "crate::user_rate_limit::json(total, ", "crate::user_rate_limit::json(perps, ",
     "the reply has no volume of spot trades"),
    (BLOCKS, ACTIONS, "known_user: action_class(body.variant().canonical_tag as u16) == Some(SignerClass::KnownUser),", "known_user: true,",
     "the owner of an agent pays"),
    (BLOCKS, ACTIONS, "            Step::Order(batch) => ActionWeight::from_count(batch.rows.len() as u64),\n",
     "            Step::Order(batch) => ActionWeight::from_count(batch.rows.len() as u64),\n"
     "            Step::ReserveWeight(request) => ActionWeight::from_count(request.weight),\n",
     "the action weighs what it buys", ("            | Step::ReserveWeight(_)\n", "")),
]


def run(tests):
    command = ["cargo", "+1.95.0", "test", "--offline", "--locked", "--manifest-path", "src/hl-node/Cargo.toml", *tests]
    done = subprocess.run(command, cwd=ROOT, capture_output=True, text=True)
    result = re.search(r"test result: \w+\. (\d+) passed; (\d+) failed", done.stdout)
    if not result:
        raise SystemExit("no test ran:\n" + done.stderr[-2000:])
    return int(result[1]), int(result[2])


def main():
    for tests in (ROWS, BLOCKS):
        passed, failed = run(tests)
        print(f"unchanged, {tests[0]} {tests[-1]}: {passed} passed, {failed} failed", flush=True)
        if failed or not passed:
            raise SystemExit("the tests fail without a change")
    for tests, name, old, new, what, *more in EDITS:
        path = ROOT / "src/hl-node/src" / name
        text = changed = path.read_text()
        for before, after in [(old, new), *more]:
            if text.count(before) != 1:
                raise SystemExit(f"{name}: {before!r} is there {text.count(before)} times")
            changed = changed.replace(before, after)
        try:
            path.write_text(changed)
            passed, failed = run(tests)
        finally:
            path.write_text(text)
        print(f"{what}: {passed} passed, {failed} failed", flush=True)
        if not failed:
            raise SystemExit("a change is not detected")


if __name__ == "__main__":
    main()
