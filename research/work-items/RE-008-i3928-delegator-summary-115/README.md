# Staking delegator summary (0x3c3ae00), node 115

Status: one complete function matches outside relocations (1198 B; 1170 of
1170 non-relocation bytes equal, 1173 raw equal; 7 relocation fields bound to
the same destinations). Partial for the staking component; it closes this one
window only.

## Observation (binary)
- 0x3c3ae00..0x3c3b2ae is one .eh_frame FDE. Arguments: output, staking state,
  user address (20 bytes).
- It looks the user up in the hybrid map at state+0x268 (40-byte ring rows, value
  at +0x18) and keeps both value words, zero when absent. It then reads the first
  word of the user row in the map at state+0x228 (48-byte rows), looks the user up
  in state+0x268 again, and subtracts that first word with a floor of zero. Last,
  it calls 0x4221a90 (the delegated total, already registered from
  RE-008-node115-staking-identity-batch-5) through GOT slot 0x64e7980 with
  state+0xf0. Output words: delegated total, the floored difference, the two
  words from state+0x268.
- Ring searches: 0x4557ad0 (state+0x268 rows, twice) and 0x4556850 (state+0x228 rows).
- No direct callers. GOT slot 0x64e7098 holds 0x3c3ae00 (R_X86_64_RELATIVE) and is
  called at 0x2a5a5f4 and 0x2a5a7b0 (info route guard 0x2a5a490, see
  RE-012-i3929-delegator-live-amounts), 0x38e7e4a (registered as the HyperEVM read
  precompile 0x0805 delegator summary) and 0x3c482d4 (callers.py).

## Reconstruction (probe.rs, dlg.rs)
`delegator_summary(state, user)` returns `{ delegated, undelegated,
total_pending_withdrawal, n_pending_withdrawals }`: undelegated is the balance
amount minus pending wei (saturating), and the pending pair is the +0x268 row.
Field names follow src/node115-staking (delegation.rs, withdrawal_queue.rs); the
four-field output matches the precompile name. The balance value is
`{ amount: u64, lockup: Option<JailingTime> }` with a non-zero date word, so
`amount` stays at value +0. `undelegated` is evaluated before the delegated call,
as in #115.

dlg.rs is only a stand-in so the call to the delegated total goes through the GOT
(its own crate); its body is not compared. That a separate crate is the reason
#115 uses a GOT call is an inference.

Build: rustc 1.95.0, edition 2024, rlib, opt-level 3, overflow checks,
codegen-units 16, PIC (verify.py FLAGS).

## Negative controls (verify.py, offline.log)
1170 single-byte changes and 7 moved destinations are rejected. Four source
edits are rejected: calling the delegated total before `available`, a plain
`i32` date (moves `amount` to value +0x10), `wrapping_sub`, and subtracting the
count instead of the wei.

## Unknowns
- The real type and field names of the state maps are inferred from layout and
  from the existing staking model; the lockup type is a layout stand-in.

## Reproduce
    python3 research/work-items/RE-008-i3928-delegator-summary-115/verify.py
    python3 research/work-items/RE-008-i3928-delegator-summary-115/verify.py --static
    python3 research/work-items/RE-008-i3928-delegator-summary-115/callers.py
