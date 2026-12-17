# RE-008 #3926 · Timeout rows through variant-two verification

Consensus, Linux x86-64 #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 1d22d2ffa2d904680b13c180b9cd65a46940ac8c. Independent MIT Rust.

## Reproduce

From root run
`bash research/work-items/RE-008-node115-block-certificate-caller/timeout-lane/check.sh`.
[Offline log](offline.log) retains linked ELF VA disassembly, input
hashes, relocation rows, toolchain, both locked profiles, independent
preimages, digests and negative controls. Uses the existing Cargo.lock
and local dependencies. Only reconstructed Rust and offline checks run.

## Evidence

The [caller trace](../tree-admission/offline.log) shows the state pair
from +80 and pointers to the TC and stake set at 0x5960769..0x5960785.
0x564b510 clears cancellation and dispatches. Under the single-lane
premises of the [fold analysis](../../RE-008-tc-parallel-abort-115/PROOF.md),
0x564c1a0 and 0x564c520 call [0x5942cc0,0x5942db9) into rsp+0x170.
The helper builds a 56-byte allocation, initializes only pair, TC+136,
row value and 20 signer bytes, and passes variant 2, key, signature
at value+8 and set through slot 0x64e64b8. It stores only byte zero,
46 or 9. A successful folder survives successful rows. The first error
takes the row slot, sets cancellation and terminates that lane. Result
projection excludes the private flag. No global error ordering inferred.

0x57e8bd0 checks membership before 0x57e8d40 and recovery slot
0x64e0ad8. The signed displacement at 0x935c60 selects 0x5823fdb,
which writes 2 and calls [0x5967d90,0x5967e75). It emits +32 first,
then four varints from +0,+8,+16,+24. Prefix bytes at 0x936313 and
the independent [nested packet](../../RE-008-node115-nested-certificate-decision/relations-digest.tsv)
ground the shared digest and recovery wrapper. Variant one has a
different frame and cannot be passed through unchanged.

## Comparison and limits

Previously the caller required an opaque reduction. In
src/node115-certificate-caller/src/timeout_lane.rs the new hook
connects either storage path to membership, serialization, Keccak,
recovery-byte checks, reversed scalars, address extraction and result
selection. The curve itself is injected. Tests use synthetic, ordered
storage images without a native key-order validity claim. Python
derives two expected addresses and digests separately with the nested
packet's independent permutation, including 250/251, 65536, 2^32 and
u64::MAX. Seven cases per storage form exercise success, either
recovery failure, mismatch, either bad recovery byte and a high QC
short circuit. Twelve complete lane results and two bypass tags plus
all call counts checked per profile. Changing variant, exchanging
rounds and dropping the error tail each fails. Earlier tree, ring,
signed and nested comparisons replayed.

Valid initialized scratch supplied by the caller only. No allocation,
unwind, concurrent scheduling, native key recovery, compiled match,
masks, registration or gate claimed. Next resolve 0x4da8e80 producer
materialization and which rows reach each lane for wrapped rings.
