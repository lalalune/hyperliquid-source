# RE-010 #3919 exchange rate hits through the per-user settlement return

Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 777bc15bff62c20a2b09828fc29bd3e220269201. Run from root with
`bash research/work-items/RE-010-node115-exchange-funding/user-rate-lookup/check.sh`.
Only locally authored Rust and static evaluators execute. The script
records versions, source hashes, FDE hashes and unrebased ELF VAs.

## Evidence

Change types: non-ui

Proof of change: The [parent](../README.md) differential used a rate leaf.
The concurrent [lookup probe](../settlement-rate-lookup/README.md) stops
at the rate load. This packet enters the serial mapper at 0x3914040 and
interprets the call at 0x391419a through return at 0x391419f, including
the position iterator, compact search or internal descent, oracle indexing,
payment conversion, record emission and reduction. The first parent user
has cross balance 100, size 3 and price 1000000. All synthetic full keys
including those above 2^63 select oracle slot zero, isolating key matching
from oracle selection. The 64-entry ring wraps at logical index 17.
The 65-entry tree has five separators and six leaves. These are supplied
layouts. No promotion or allocator behavior is inferred.

Test results: [probe.py](probe.py) and [compare.rs](compare.rs) agree on
264/264 cases at both opt levels 0 and 3. The empty, compact and tree
fixtures emit 0, 62 and 63 records. Both signed zeros bypass oracle and
writes. A quiet NaN and either infinity reach the cross balance and
accumulator stores with zero payment and retain the original rate bits in
the record. The probe checks instruction visits even when values stay
unchanged. Reversing parity at 0x4205617 suppresses the NaN record.
Changing wrap equality or the child offset loses a nonzero payment.
Four tests also passed with
`cargo test --locked --offline --manifest-path src/node115-funding-settlement-user/Cargo.toml`.

Runtime logs: [offline.log](offline.log) contains the target stream and
all three stream digests. Columns are count, head, key, record count,
record rate bits (zero for absence), signed total, cross balance and first
accumulator as unsigned words. The other accumulators are outside this
comparison. The 289 bytes at 0x4551d60 match the existing foundation
rebuild with no masks. No new window or gate proposed. Parent allocation
and diagnostic contracts apply. No outer reduction, native execution,
whole-function Rust identity for the mapper or user, or ABI claim.
Next check how a later oracle failure affects already accumulated records
and balances for multiple positions in the same user.
