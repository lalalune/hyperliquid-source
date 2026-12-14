# RE-010 · Account movements during order placement

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Which state surrounds the inner market operation, and which failures
change the order reply? The [placement gate](../RE-010-node115-exchange-placement-gate/)
calls the following six entries. The last path for each market has
shifted fields from +0x7c0 onward (+0xb70). The operation depth and
clock stay at +0x58 and +0x60.

| Entry | Next wrapper | Operation | Event processing |
| --- | --- | --- | --- |
| 0x2c3a010 | 0x2c3cb80 | 0x23ea310 | 0x2419810 |
| 0x5593810 | 0x559c760 | 0x58fc770 | 0x593a7a0 |
| 0x5591630 | 0x559d110 | 0x5900070 | 0x593b2f0 |
| 0x22e7ad0 | 0x2c3b470 | 0x22e8390 | — |
| 0x5af0be0 | 0x5591ce0 | 0x5af3990 | — |
| 0x5af0760 | 0x558bb80 | 0x5af2180 | — |

## Observations

* 0x2a8a770 resolves the original address for the +0x3c byte. In a
  singleton row the returned pointer is row +8. Class 4 uses +0x7b8,
  class 3 uses +0x7b9. With the corresponding flag clear, 0x239e390
  or its inlined counterpart updates both windows in the keyed table at
  +0x9b0. Both must exceed their maxima to return 0x186. The counts
  and timestamps survive rejection. Only admission increments the
  user's +0x30 and exchange +0xaa8.
* Wrapped placement calls 0x2a88af0 with descriptor two, including a
  sweep at 0x2a84e60. Restoration follows the operation even on a
  market failure. At 0x22e7b80, side XOR 1 selects the spot pair word
  for preparation. Bids use quote, asks use base.
* With class 2, +0x7b9 clear, +0x42af set and nonzero PDI, the perpetual
  path moves the DEX quote before placement. Quote zero starts on DEX
  zero. Other tokens start on spot. 0x2c3a34e reads +0x42af again before
  moving back. Attempt counters at +0xab0 and user +0x38 advance inside
  0x2a83ef0. The two DEX legs at 0x2a8447d and 0x2a84500 use the same
  quantity. A failed second leg reaches 0x2a83e50 to credit the source.
  The probes separately reject initial withdrawal, credit and reverse
  credit. These failures leave the inner operation's reply intact.
* The word at +0x58 increments and decrements with saturation around
  execution. Starting at MAX therefore ends at MAX minus one. The
  perpetual wrapper converts the high-bit sentinel at result +0 to
  0xc8, with external asset at +4 and the first reason word at +8 of
  the status. The spot status is forwarded.

## Implementation and verification

`src/action-dispatch/src/account_preparation/order.rs` reuses the
[window](../RE-010-node115-account-preparation/) and movement paths
in `account_preparation.rs`. Its two-DEX movement now compensates a
failed credit. `src/exchange/src/placement_accounts.rs` implements
the market-specific mapping. `placement_gate.rs` and `priority_debit.rs`
can keep one live admission through the batch and priority debit.
The caller supplies effective classes, account limits, the ledger book
and time. Inconsistent model state returns a separate error in
`trading.rs`. Integration tests in `exchange/tests/trading.rs` and
`account_preparation/ledger/tests.rs` exercise a batch and a rejected
operation with actual ledger balance changes.

Run `python3 -B research/work-items/RE-010-node115-exchange-placement-accounts/verify.py`
from the repository root with Rust 1.95.0 and cached dependencies.
The digest-checked interpreter follows the six entries, class reads,
window updates, sweep and movement branches. It supplies fixed risk
values with no positions, transfer results with fixed input balances,
the inner operation, empty event processing, group storage, non-vault
lookups, allocation and cleanup. The operation can change +0x42af.
Initial probe layouts put the class at row +0x3c and cleared 112 bytes
for the perpetual result. The corrected offsets use the returned
pointer and the 88-byte result, preserving the following stack words.

For each entry 1,116 cases match the Rust driver on the reply projection,
depth, both windows, counters and ordered risk, movement and operation
trace. Each path includes 81 window rejections, 528 inner rejections
and 507 successes. All 36 one-byte changes alter observations. The
address bindings, FDE ranges, hashes, counts and controls are in
`records.json`. Raw rows regenerate under `work/exchange115/placement-accounts/`.

These checks use ordinary spot inputs with the preprocessing flag
clear and an absent extra value. Special spot preprocessing, populated
events, complete error payloads, live risk calculations, matching,
fees, full ledger equivalence and native byte coverage remain open.
This packet does not advance a full-scope gate.
