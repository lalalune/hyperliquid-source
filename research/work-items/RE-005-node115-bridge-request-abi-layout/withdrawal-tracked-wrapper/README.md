# RE-005 #3917 bridge tag-five wrapper through tracker cleanup

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
at base 617034081f8bb299a40154f30a66c20fa4ea8525.

## Reproduce

Run `bash research/work-items/RE-005-node115-bridge-request-abi-layout/withdrawal-tracked-wrapper/run.sh`
from repository root. See run.sh and offline.log for versions, build options
and hashes. Combined log omits checkout prefixes and trailing whitespace.
Only independent Rust and synthetic fixtures run.

## Evidence

Change types: non-ui
Test results: 19 Cargo tests each in debug and release. Both opt levels 0 and 3 matched 5,817,900 bytes in 12,300 cases each. The withdrawal-selection-owner replay also passed unchanged.
Proof of change: src/node115-bridge-request-abi/src/handoff.rs and tracker.rs connect the previously separate encoder, reply gates and tracker. A missing pair can no longer take direct tracker insertion through this wrapper. Only the caller output is a native projection.
Runtime logs: [offline.log](offline.log)

ELF VA 0x44d7210..0x44d7860 is one decoded FDE. The log includes its
hash and selected instruction bytes. R8+16 through +87 are saved before
the unsigned guard at 0x44d727d. Tag 5 at 0x44d72db routes the two
addresses and two words to the producer described in the parent packet
and withdrawal-caller-guard. The first callback exposes that intermediate
224-byte encoding and models the continuation through 0x44d73c7. This
is a test boundary. The encoding is not the native call signature.

A byte-one failure and the earlier 0x44d7382 conversion converge at
0x44d73ce. See withdrawal-reply-gates for address and later reply checks.
Only the 0x1a2 second reply proceeds. Outer and nested tree misses branch
to 0x44d77c0, as do the ring misses in withdrawal-pair-rings. A hit
moves the saved 32-byte payload behind tag one and passes the saved
72 bytes via R9. The tracker receives the same logical pair at 0x44d7765.
The word store at 0x44d776e precedes the sentinel test and both cleanup
branches. The wrapper discards the owned copy from withdrawal-selection-owner
even when the original remains selected. Internal outcomes stay separate.

## Comparison and limits

Each scenario uses a baseline and 1024 single-bit changes before scenario
overrides. The static oracle reads tag immediates, address offsets, guard
and auxiliary spans from the target and uses the parent ABI word rules.
Every record checks both callbacks, internal branch, group count, encoded
argument, all output bytes, pair count, selection prefix and stored row.
Cases include guard equality, early errors, address mismatch, high-byte
second tag mismatch, each level of missing pair, missing epoch, conflicting
selection, exact two-thirds, crossing, existing selection and replacement.
The 2:1 tie uses withdrawal-active-quorum. Admitting equality at the
guard or quorum, bypassing a miss or displacing auxiliary bytes each fails.

Stable initialized inputs, synthetic helper results and empty secondary
stores only. No signature, intermediate hash, native tree layout, allocator
or runtime equivalence claim. No wrapper byte comparison, masks, registration
or gate requested. Next trace the input variant and error conversion at
0x44d734e..0x44d738c before the first callback.
