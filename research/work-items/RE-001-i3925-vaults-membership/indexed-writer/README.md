# RE-010 #3925 · Indexed credit and debit through occupied writeback

Vaults, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 578fd70016a3793d83385d201a00de39e4745368. MIT.

## Evidence

Change types: non-ui

Proof of change: before.txt records E0599. Movement::apply_indexed_occupied
in src/node115-vault-weight-update/membership.rs replaces the caller's
row index with the detached index allocation. It reuses the crate's
amount.rs address_hash, now crate-visible, and the packed probe.

Runtime logs: results.txt, target.txt and rechecked sibling
occupied-balance/target.txt. ELF VA writers 0x4472ea0 and 0x447db40
read ledger+0x98 and +0xa0 after the signed amount guard. Calls at
0x4472ee7 and 0x447db87 enter FDE [0x4717440,0x47175ab), including
the call at 0x47174b4 into [0x45927a0,0x4592977). RAX becomes the
second argument to 0x3ee6740. A nonzero bucket end reaches 0x4717ed0
with zero discriminant, then 0x4717f80 resolves its row. Both writers
run through return on hits, including membership and row+72 writeback.

Test results: 28 Rust tests and 2304 offline comparisons in each profile.
96 synthetic key/seed pairs x four probe depths x two directions x three
outcomes. A colliding row differs in one of 20 bytes, with a later
candidate after an empty lane. The interpreted helper supplies fixture
placement. Neither the hash nor the bucket is supplied to Rust. Compare
status, overflow event, context, three rows, reverse index and one leaf
(3727872 bytes). 768 duplicates, 768 insertions, 768 overflow observations
across hits, and 768 stops at the first vacant instruction 0x4472f3c or
0x447dbdc. Redirecting either writer's seed load to the other offset
changes 764 snapshots each. No normalization.

## Reproduce

From root with make fde-index output, default linker. Baseline requires
the base object and should fail with E0599.

~~~bash
d=research/work-items/RE-001-i3925-vaults-membership
q=$d/indexed-writer
bash "$q/baseline.sh"
bash "$q/target.sh" | diff "$q/target.txt" -
bash "$d/occupied-balance/target.sh" | diff "$d/occupied-balance/target.txt" -
bash "$q/check.sh"
~~~

Static interpretation only, with hooks for copies, memcmp and overflow
reporting. Synthetic controls exercise lookup semantics without asserting
allocator reachability. None on miss preserves the state at branch entry.
Vacant writes, allocation, unwinding and full caller integration remain
open. No compiled match, registration or gate. Next trace the empty-row
initializer and insertion call at 0x4717f4e into 0x3ec8320.
