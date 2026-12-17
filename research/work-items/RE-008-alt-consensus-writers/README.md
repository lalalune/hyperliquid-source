# RE-008 · Consensus writer placements for #3926

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The question at base 75c8c652c was whether the 106 remaining relocation
fields in 23 signing, tree, timed, timeout and depth writer comparisons
could be resolved using other FDEs and existing ABI labels.

## Evidence and assumptions

Replay checks the target digest, actual unwind ranges, compiler body
hashes and the recorded relocation kind, addend and empty slot. It reuses
the five Rust packets' operand roles. The direct calls depend on existing
symbol assignments, including the two round specializations. This is a
placement test conditional on those roles. It does not infer a unique ABI
from the machine code.

* The eight limb calls in the owned Signature counter at 0x5967f70
  agree on 0x5822b90. The eight in the borrowed counter at 0x59680a0
  agree on 0x5822850. The respective round writers at 0x542c7d0 and
  0x542cb90 require that distinction. Three buffer writers agree on reserve.
* Two other tree traversals reference the same Location and unwrap pairs
  for navigate.rs lines 534 and 161. Two word counters give the checked
  addition pair for write.rs line 78. Replay checks path suffixes, lines,
  columns, GOT referents and helper labels.
* For each PC32, PLT32 or GOTPCREL slot the signed displacement is the
  bound destination minus the end of the field. Replay builds all bodies
  before comparing them. linked.bin contains the placed compiler bodies.
  linked-comparison.json lists peers, bindings, changed offsets and hashes.
  Each registered prior_candidate preserves the original comparison.

The result rises from 10,772 to 11,146 raw-equal bytes across the same
11,146 bytes. There are no masks or new extents. Each field mutation and
one opcode mutation per body break equality. Tests also reject conflicting
or missing peers, an incorrect Location, a bad addend and a nonempty slot.
Helper internals, full component coverage and whole-ELF identity remain open.

## Offline replay from repository root

```sh
python3 -B research/work-items/RE-008-alt-consensus-writers/replay.py
python3 -B -m unittest -v tests/test_alt_consensus_writers_115.py tests/test_consensus_timed_writers_115.py tests/test_consensus_i3926_peer_relocations_115.py
(cd research/work-items/RE-008-alt-consensus-writers && sha256sum -c MANIFEST.sha256)
```

See offline.log for the pinned Rust cases, original reference census and
consensus crate test summaries. The separate writer-depth cleanup crate
could not build offline because cc 1.13.0 was missing. Replay uses existing
hash-checked compiler output. No captured program was executed.
