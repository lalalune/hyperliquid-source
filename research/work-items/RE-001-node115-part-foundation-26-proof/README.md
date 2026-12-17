# RE-001 #3906 foundation · bounded-offset caller #115

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All addresses are ELF VAs. Source and reference base before this commit
a8a597a5cd2e3aaf821bf7a9f781c8ba301a7277

Which row addresses reach the two calls following the bounded-offset lookup?
The existing RE-001-node115-ring-offset packet stops at the leaf relation.
The catalogue credits 83/83 bytes to node115-fp-bounded-offset-45514d0 in
the separate first-party census. The seed list is empty. Here the no_std
crate's lib.rs supplied only bounded_offset, with adversarial.rs and
target_vectors.rs covering scalar inputs. select_row now composes it with
the caller using core alone. tests/caller.rs adds three cases.

## Observations

offline.log records Python, rustc, Capstone and pyelftools versions, both
FDE extents and hashes, and unmasked instruction bytes. verify.py reads
the CIE encoding and PC-relative FDE fields directly, linearly decodes
both ranges in x86-64 detail mode and follows the indicated slice.

* At 0x3d6ec5d R15 takes [RBP]. NEG and JNO route to 0x3d6ecb0 unless
  signed negation overflows. Fallthrough at 0x3d6ec69 exits this model.
* RDI takes RBP and the E8 at 0x3d6ecb8 calls 0x45514d0. The leaf reads
  +24, then for nonzero length +0 and +16. Its AL bit 0 and unsigned
  RDX >= [RBP+24] checks in the caller each branch to 0x3d6ed12.
* At 0x3d6ecca R14 accumulates [RBP+16] on top of RDX. CMP, MOV,
  CMOVAE and SUB subtract R15 once at or above equality. SHL by six
  precedes addition of [RBP+8]. RSI receives R14 for 0x3c6d3d0 and
  R14 plus 32 for 0x3c6d260.

## Inference and limits

The raw words behave as capacity, base, head and length on this path.
The overflow sentinel 2^63 selects the alternate path even for zero length.
For stable words the leaf's successful offset is below length, so the
second rejection edge is unreachable with genuine leaf output. The
checker visits all 57 selected instructions, without claiming all edges.
It computes only consumed flags and assumes normal return preserving R14
and R12 across the first consumer. Neither consumer's effects, alternate
lookup, original type, valid object invariants nor full caller are proved.
Next trace the two consumers' reads. No captured code runs. No new compiled
byte identity, registration, relocation closure or gate credit is claimed.

## Evidence

Change types: non-ui

Test results: Seven Rust tests passed. Replay from repository root with
the materialized artifact and work directory.

```sh
p=research/work-items/RE-001-node115-part-foundation-26-proof
make doctor
make verify
cargo +1.95.0 test -j2 --offline --locked --manifest-path src/node115-bounded-offset/Cargo.toml
python3 "$p/verify.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Proof of change: 2,662 boundary combinations and 512 seeded random
inputs (four words each) matched optimized Rust across the caller
slice and entire leaf. Corrupting the decoded input copy at 0x3d6ecd8
from 43 to 47 changes CMOVAE to CMOVA. At exact wrap the observed pair
(100,132) then becomes (612,644), rejected by comparison with the original.

Runtime logs: [Offline comparison and tests](offline.log). The verifier
builds an independent Rust driver under work and compares every result.
