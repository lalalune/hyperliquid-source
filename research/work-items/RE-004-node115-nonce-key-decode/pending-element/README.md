# RE-010 #3914 · Pending removal set reader and ordering

l1-shared, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 5f0602f40b33d309246322c0f5dd6b06105ac3cb.
From repository root run
`bash research/work-items/RE-004-node115-nonce-key-decode/pending-element/replay.sh`.
Only reconstructed code runs. See offline.log for tool versions, source
and input hashes, FDE bounds and selected instruction bytes at ELF VAs
(file offsets subtract 4096). Includes tracker-object replay, locked
offline tuple feature tests, Clippy and rustc release probe.

## Evidence

Previously the pending value was opaque. At 0x1dd1300 the second tuple
member enters 0x1e3c060. Both list and nested pair open with '[' and
check mode/depth. The presence helper at 0x1dbe700 runs once per entry
and twice inside each pair. A zeroed 20-byte address uses 0x1e3e180,
as in quoted-field. At 0x1e3e040 a quote and the same string scanner
(GOT 0x64e08f8) precede conversion at 0x26f99a0. Three words return at
+4,+8,+12 on success. Zero in the first takes the missing #1 branch
at 0x1e3c344. Closing via 0x1d77cf0 precedes insertion.

At 0x243d6e0 each 32-byte entry compares by memcmp of 20 bytes, then
signed +20 and unsigned +24,+28. Equality jumps to 0x243d802 and
returns without insertion. A miss descends or calls 0x26de180. The
caller ignores AL and continues. This supports BTreeSet semantics in
src/node115-nonce-key-decode/sequence/pending.rs under normal allocation.

## Results and limits

20 debug and release tests passed. 66,567 static comparisons agree,
including 1,024 ordered pairs, one reversed 32-entry list, all mode and
depth bytes crossed on that list and six failures. Inverting each word's
signedness changes 256, 64 and 32 results. Keeping duplicates changes 32.
The probe uses synthetic slash-separated words for successful callback
outputs. No target text grammar asserted. No error cursor, allocator,
unwind, native layout equivalence, two-build comparison, masks, byte
registration or gate claimed. Next trace outer key collisions and connect
both tracker callers.
