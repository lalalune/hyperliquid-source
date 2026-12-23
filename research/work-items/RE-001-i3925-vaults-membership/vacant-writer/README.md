# RE-010 #3925 · Credit and debit on a vacant ledger entry

Vaults, Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base cedf6afee06dff22de7879409cc2e292f06c53dd. MIT.

## Evidence

Change types: non-ui

Proof of change: before.txt shows E0599. Movement::apply_indexed in
src/node115-vault-weight-update/membership.rs now resolves hits and
initializes missing rows with available storage through membership and
signed writeback. The older occupied adapter stops at a miss.

Runtime logs: results.txt and target.txt. ELF VA calls at 0x4472f67 and
0x447dc07 (sibling occupied-balance/target.txt) reach FDE
[0x4717ed0,0x4717fa2). Nonzero RSI selects the initializer and call
0x4717f4e into [0x3ec8320,0x3ec87a5). At 0x3ec8370 triangular probing
takes the first high-bit lane. The previous byte's low bit consumes
growth for FF but preserves it for 80. Writes at 0x3ec847f and 0x3ec8483
mirror the tag. The previous item count becomes the reverse index.
0x3ec8542 copies 152 bytes including the hash at +120 and key at +128.
The two 8s and 0xf6401a are observed constants with unresolved types.

Test results: 29 Rust tests and 1536 static comparisons per profile.
64 key/seed pairs x 4 probe depths x empty/deleted/hit x both directions.
Compare ledger, all 56 rows, index, one leaf, membership result and event.
Raw target hash and differences retained. All 8192 differing bytes
are the two uninitialized ranges [116,120) and [148,152) on 1024 appends.
Only those bytes are replaced by fixture padding before equality.
Changing the initializer or tag shift alters 64/96 raw outputs each.
Short storage, missing tree backing and exhausted growth reject atomically.

## Reproduce

From root with make fde-index output and default linker. Baseline needs
the base Git object and is expected to fail.

~~~bash
d=research/work-items/RE-001-i3925-vaults-membership
q=$d/vacant-writer
bash "$q/baseline.sh"
bash "$q/target.sh" | diff "$q/target.txt" -
bash "$d/occupied-balance/target.sh" | diff "$d/occupied-balance/target.txt" -
bash "$q/check.sh"
~~~

Static interpreter with copy, comparison and overflow hooks. Synthetic
controls isolate branches without assuming allocator reachability.
Rust preflights membership before committing detached buffer writes.
No intermediate instruction ordering, allocator, unwind, compiled match,
registration or full gate claimed. Next trace row growth at 0x3ec85fc.
