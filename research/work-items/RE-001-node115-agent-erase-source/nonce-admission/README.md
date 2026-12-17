# RE-010 #3914 · Persistent nonce admission on decoded trackers

l1-shared, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base d709cb9c8cbf92f91895fc65a1220e71f8f414b4. Run from project root
`bash research/work-items/RE-001-node115-agent-erase-source/nonce-admission/replay.sh`.
Offline log includes hashes, versions, FDEs, linked ELF VAs, caller bytes
and replay results. Only independently reconstructed programs run here.

## Caller evidence

Previously the decoded nonce rows could be read and removed. The separate
l1-shared ring and exchange projections did not mutate these tracker rows.
0x2c766e0 saturates exchange +0xb40 before looking up RCX in the tracker
at +0x3af0. The slot 0x64e7ee8 resolves to 0x3be7e80. That function
hashes 20 bytes, probes the +0xd8 map and returns a 64-byte row by index.
On miss it constructs a zero-length deque with aligned dangling pointer
8 and calls 0x3ec72b0 before returning the new row. No rollback occurs
on error. Slot 0x64e7ef0 takes the resulting row, clock from +0x60,
original RDX as window address, original R8 as nonce and zero as pending
pointer. Only status 0x1a2 increments +0xb48 with saturation. The second
xref at 0x5484ba8 corroborates the pair. Error records are forwarded,
with only defined fields modeled here.

At 0x4228310 the address predicates and three inline comparisons select
400 or 100. The input table must be the 19 #115 entries (available as
l1_shared::nonce_set::EXPANDED_WINDOW_ADDRESSES). Explicit injection
avoids a crate cycle. The check at 0x4228080 uses the ring floor first,
then packed Gregorian date and unsigned time fields with millisecond
truncation, then duplicate search. Insert and trim only on success.
The adapter operates on ordered logical vectors. Native capacity, hash
buckets, error padding and allocation failure are outside this comparison.

## Comparison

The RE-010-node115-nonce-ring-persistent-vectors packet separately derived
the frozen outputs by offline interpretation. Here we verify its two TSV
hashes, decode twenty initial states and reload twelve times through
read_agent_tracker including an unrelated row. Each step checks defined
tag and error words, length, FNV64 over every little-endian element and
cumulative counters. Counter expectations are inferred from caller bytes.
The wrapper vectors cover the ring, not caller memory. The first probe's
Moment conversion rejected 23 noncanonical clocks with leap nanos outside
second 59. Using raw packed Words preserves those inputs and the signed
year shift while keeping Moment validation intact.

2,710/2,710 steps agreed (2,000 successes, 333 low, 141 high, 236
duplicate). Forcing ordinary windows, flipping nonce bit zero or adding
one ordinal changed 2,170, 2,710 and 2,697 respective outputs including
downstream state. The Rust boundary test covers saturated counters, a
failed first attempt, equality, duplicate, pending cleanup and reuse.
Prior tracker replays passed before refreshing the parent lib hash.
No captured execution, codegen match, mask, registration or gate claim.
Next trace the expiry pass at 0x3be7fc0 and its relationship to cleanup.
