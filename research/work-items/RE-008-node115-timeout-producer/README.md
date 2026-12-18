# RE-008 #3926 · Parallel inputs to timeout verification

Consensus, Linux x86-64 node #115, ELF virtual addresses, exclusive ends.
Target `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 1d8a36add1. Static, partial result for identity.

## Evidence

[Batch 24](../RE-008-node115-consensus-identity-batch-24/README.md)
bound the timeout check at 0x5960390 to a producer constructor but left
the latter unmatched. At 0x5960748 the caller addresses the result at
rsp+80 and passes r15. The call at 0x5960750 enters 0x4da8e80. Two
16-byte copies from rsp+80 and rsp+96 place the result at rsp+24 and
rsp+40 behind three words. The call at 0x5960785 enters the
[dispatch](../RE-008-node115-consensus-identity-batch-2/README.md)
that tests the first word of this result.

The constructor negates the first input word and tests overflow. Only
0x8000000000000000 selects the tree. It passes input+8 and a temporary
to 0x51f57d0 and returns zero followed by three words. The helper
duplicates the root and height in two traversal cursors and forwards
the count at iterator offset 64. A null root selects zero state and
zero count. The call at 0x51f5830 enters 0x5b772f0.

On the ring path, input+24 is the count. For an empty ring, both
lengths and the start index are zero. Otherwise the head is reduced by
one capacity if needed, then the count is split at capacity minus head.
The first span starts at base plus head times 104 (0x4da8ee0), the
second at base. Equality at the split boundary gives zero second length.

## Implementation and comparison

[producer.rs](producer.rs) models the signature with the round and
two four-word parts plus a byte, following batch 24. The map key is 20
bytes. Both branches use real Rayon shared iterators. The ring chains
two slices and the tree collects reference pairs. This is a compatible
layout and implementation. Field identities, source wrappers, placement
and exact original Rayon release remain inferred.

| Complete FDE | Raw equal | Outside RELA | Placed |
|---|---:|---:|---:|
| Producer 0x4da8e80..0x4da8f20 | 157/160 | 156/156 | 160/160 |
| Rayon tree 0x51f57d0..0x51f583e | 107/110 | 106/106 | 110/110 |

Two relocation-qualified windows, zero raw-equal and zero unmatched
among these two. Only 160 bytes are first-party. [census.py](census.py)
checks the full STT_FUNC sizes, FDE ranges and both RELA edges to actual
object definitions. The only masks are four-byte PLT32 displacements at
+0x1d and +0x61 respectively. Each addend is -4. The predicted bytes
use S + A - P at the observed target destinations. CIE bytes, FDE range,
augmentation size and CFI agree excluding record links, start pointers
and trailing zero padding. Neither function has an LSDA. Neither has
other code relocations, vtable loads or external data references.

[Records](census.json) index the unlinked [object bytes](bodies.bin).
[Offline log](offline.log) gives target bytes, hashes, CFI and controls.
Truncation, extension and all 270 single low-bit flips fail. Omitting
the round gives 164 bytes. Inline thresholds 35 and 85 give 94 and 238
bytes. Threshold 55 keeps the tree conversion out of line and folds
the ring conversion into the producer.

## Reproduce

From the repository root on Linux x86-64, Python 3.12 with pyelftools,
Cargo and rustc 1.95.0. [build.sh](build.sh) builds only the locked
Rayon 1.10.0 package and dependencies in two fresh directories using
the [existing manifest](../../../src/node115-risk-spot-keyed-refresh/Cargo.toml).
Cargo.lock SHA-256 is
`ce244d819a20d67fd5d4a02ec93391ee8b46885c266eaf33bb54a42dbdd894c3`.
The probe uses ThinLTO, PIE, opt-level 2, four units and checked overflow.
The verifier reuses ELF readers from the validator-weight-folds packet.
No captured or probe execution.

```sh
d=research/work-items/RE-008-node115-timeout-producer
(cd "$d" && sha256sum -c MANIFEST.sha256)
bash "$d/build.sh" >work/timeout-producer.log
cmp "$d/offline.log" work/timeout-producer.log
objdump -d -Mintel --start-address=0x596073a --stop-address=0x596078a artifacts/node/115/hl-node
```

## Remaining gaps

The vector collector at 0x5b772f0 is bound by role and destination.
Its rebuilt symbol is 271 bytes against 768. It is outside this lane
and receives no credit. The check and dispatch are separate prior
comparisons. No joint link, scheduler behavior or whole-component
identity is established. The next question is whether the signer
collector at 0x4dffc40 can share the same iterator boundaries.
