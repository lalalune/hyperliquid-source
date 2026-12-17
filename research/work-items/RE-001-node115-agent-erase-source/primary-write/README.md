# RE-010 #3914 · Primary writes and the pending-owner check

l1-shared, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 5773ecec3ceb128afa2cc183d01a81c2bc13e678. Run from repository root
`bash research/work-items/RE-001-node115-agent-erase-source/primary-write/replay.sh`.
offline.log contains the offline test output, exact FDEs, linked ELF VAs,
relocations, selected instructions, source hashes and tool versions.

## Evidence

Before this change decoded trackers could erase directly, bypassing
the pending check. The tracker feature now provides clear_named and
write_primary after account and deadline checks. At 0x2c75ac7 the
pending length lives at exchange +0x3c20. A singleton compares all 20
owner bytes and larger maps use +0x3c10. Membership returns 0x173 even
when the set is empty. The tracker passed in RSI at 0x2c75b1c starts at
+0x3af0, giving the same +0x120 pending map as the decoder projection.
The absent-name niche takes 0x2c75ba8. A present name and zero key take
0x2c75e47 with owner in RDX, copied clock from +0x60 in RCX and name
pointer/length in R8/R9. Relocations resolve both writers.

At 0x3be8990 a reverse hit requires matching owner and primary key.
Renewal replaces expiry without scheduling. Fresh writes add a reverse
binding and displace the old primary if present. Zero calls 0x4715c00.
For multiple entries its 0x3ed5120 path decrements length and moves the
last 64-byte row over the selected row at 0x3ed5246..0x3ed5286. The
three-owner test distinguishes this from shifting. This order inference
is static. The single-owner cases below cannot distinguish the two.

## Comparison

Replay checks the existing RE-010-node115-agent-approval detached
instruction model against frozen records including 35 mutations. check.py
adapts its initialize inputs to tracker tuples with additional nonce
sentinels. It supplies the previously resolved deadlines for these cases.
76 primary and zero-key named writes agree on status, primary, extras,
pending and sorted reverse pairs. Per-row output gives zero-based
writes.jsonl index, internal status (success 418) and state result hash.
Changing key, expiry, clock, name or reverse binding broke agreement.
The earlier 9,600 erase comparisons, parent verifier, debug and release
tests and strict Clippy passed before updating live source hashes. Old
sources and logs remain at the base. Shared catalogue-check reported
stale README.md at base. No captured execution, physical hash table,
outer authorization, runtime, compiler byte comparison, registration
or gate claim. Next connect named nonzero writes and their cap payload.
