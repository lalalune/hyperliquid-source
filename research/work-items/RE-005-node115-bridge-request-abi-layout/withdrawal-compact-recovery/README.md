# RE-005 #3917 bridge compact recovery to withdrawal vote

Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
Base d1bf6c9619038eb9bc995b14f686edcc279d709c.

## Reproduce

From the checkout root run
`bash research/work-items/RE-005-node115-bridge-request-abi-layout/withdrawal-compact-recovery/run.sh`.
[offline.log](offline.log) records compiler, versions, input hashes, ELF VAs,
FDE extents, disassembly slices and comparison hashes. Paths shortened
and trailing whitespace stripped. No captured execution.

## Evidence

Change types: non-ui
Test results: 19 Cargo tests in each profile. Both opt 0 and 3 matched 1,438,720 bytes across 5,120 cases each.
Proof of change: src/node115-bridge-request-abi/src/tracker.rs previously required a finished recovery reply. process_signed_withdrawal takes a compact curve operation and error constructor and carries the result through the real roster and vote path.
Runtime logs: [offline.log](offline.log)

0x44d722e..0x44d7270 stages R8+16..88 at RSP+352. The call
at 0x44d73c1 passes that area and the converted digest to slot
0x64e0ad8. See also RE-010-node115-action-public-recovery for the
existing shared wrapper comparison. This no_std caller independently
models its scalar order and dispatch without a certificate dependency.
The replay follows eight loads, byte swaps and stack writes and reads
the signed offsets at 0x466818. An initial replay incorrectly expected
an immediate error destination for 2..26. Those entries actually land
at 0x1536b50 and take JBE to 0x1536f22. Parse and recovery failures
meet at 0x1536f0f. The returned handle from 0x14cca30 survives in
output +8 under tag 126. Success compares the low 20 Keccak bytes
against the separate expected signer before lookup.

## Comparison and limits

The replay extends the roster packet's ELF and digest model. It checks
all v bytes and four modes, corrupt addresses, failed curves, amount
guard precedence and changed trailing bytes. The trace compares curve
ID, both scalars, digest, entire caller reply and all nine stored words.
The point is a synthetic coordinate buffer and the handle is a sentinel.
No curve correctness, native handle ownership, new compiled match, masks,
registration or gate claimed. Next validate the integration with a real
public recovery fixture and the embedded contract records.
