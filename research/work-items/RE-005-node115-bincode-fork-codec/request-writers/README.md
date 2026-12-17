# RE-005 | Join request sizing and emission through the fork

Serialization, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
on base cd54f759b372280eaa33f590b196eeb463502781.

## Evidence

Change types: non-ui
Test results: 63 passed per profile. The vector differential passed
37249 pairs and the size differential passed 744980 counter states.
Proof of change: src/bincode-fork/src/enc.rs adds Encode for the previously
decode-only request. tests/request_writers.rs covers canonicalization,
unit tags, a 13-byte request and partial marker commits.
Runtime logs: check.log records the offline Rust runs and static ELF reads.

## Reproduce

From repository root on Linux x86-64 with hydrated ELF and pinned Rust run

    bash research/work-items/RE-005-node115-bincode-fork-codec/request-writers/check.sh

See check.log for versions, hashes and complete GNU disassembly of seven
FDEs. Addresses are ELF VAs. No target code ran.

## Observations and implementation

At 58241f0 the caller clears the count at stack +48 hex, calls 5aaa740
at 582422b and requires success 8. The measured size reaches slot 64df480
(relative relocation 6355830) for positive signed sizes. Negative size
and null allocation reach slot 64df498 (141e264). The vector starts
empty with that capacity. At 58242aa the same request reaches 5aaab70,
with a second check for 8 and separate error cleanup.

In both passes the request discriminant selects a u32 constant from
459e6c, 45a05c or 459fbc (0, 1, 2 respectively). Only zero proceeds
to offsets 8 and 16 after the tag write succeeds. The size calls use
58220e0 and 5822b90. Vector calls use 5821f30 and 5822910. The latter
two u64 operations per tag-zero pass stop on first error. The fork's
existing encode_to_vec_sized drives both passes through the new impl.

diff.rs checks standard settings against the separate RE-005 buffer
writer and size-state implementations for every ordered pair from 193
distinct values around powers of two and wire cutoffs. Every pair
round-trips and the measured size agrees with emitted length. For
headroom 0 through 19 the check compares success and final count,
including the marker store before the payload bound check at 5822bcf.
The real caller starts at zero and cannot overflow on these requests.
Synthetic overflow projects the pre-failure state only. The short slice
test checks the Rust adapter. Deliberately changing the reference tag
to one is rejected.

## Limits

This extends the fork API with a logical comparison. Prior compiled
writer comparisons in RE-005-node115-transport-runtime-logic-wave3-byte-matches
remain separate. No new compiled registration, masks, allocator or
unwind equivalence, raw invalid enum states or full gate claimed.
Next follow the response status size and vector writers including
the separate inner and outer option markers.
