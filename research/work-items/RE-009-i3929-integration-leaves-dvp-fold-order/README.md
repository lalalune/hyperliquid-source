# RE-009 #3929: Bridge2 dvp folds deque records into shared root leaves

- Component: storage / abci; static observation and conditional preimage composition.
- Target: Linux x86-64 hl-node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source baseline: `5f703b3c60e46fe202d9b4d32536ab6eae602ea8`.
- Main inspected after successful fetch: `a3b36188d`. Its changes since this
  checkout add no overlapping integration-leaf implementation. Earlier
  bridge-scalars packet is preserved. No engine, formats or gate changes.

## Finding

Bridge2's named checkpoint field `dvp` at +0x60 feeds root slot [8,2].
The 80-byte records are visited in logical deque order, first the suffix
starting at head, then the wrapped prefix. Each record visits the SAME
two-child destination; the elements are not separate root children.
Its second child is a five-child payload subtree, also reused on every visit.
Thus for a nonempty, valid materialized deque, four additional leaf preimages
are established:

| Root path | Bytes appended from each 80-byte record, in deque order |
| --- | --- |
| [8,2,0,1,0] | +0x10..+0x18: eight unchanged little-endian bytes |
| [8,2,0,1,1] | +0x18..+0x20: eight unchanged little-endian bytes |
| [8,2,0,1,3] | +0x20..+0x28: eight unchanged little-endian bytes |
| [8,2,0,1,4] | +0x28..+0x48: 32 unchanged bytes |
| [8,2,1] | One eight-byte little-endian element count, including count zero |

The first four streams concatenate each selected field across records. They
exclude timestamp storage, enum storage, padding and the count. The count is
visited AFTER the element stream, once. Empty dvp visits only the count;
this packet does not replace its unmaterialized element child with empty
hashes. This corrects a tempting but unsupported per-record-child model.

These are memory-offset identities, not recovered payload field names.
The projection consumes synthetic materialized storage, not checkpoint bytes,
and is not a parser or an engine replacement.

## Original native observations

Coordinates are original ELF virtual addresses, not rebased analysis addresses.
`native.json` includes exact bytes and actual indexed FDE bounds for every
window. `observations.txt` contains 2,361 bytes of bounded Capstone disassembly.
No masks, transplanted code or claimed whole-function equivalence.

- At 0x5afbb54, the named serializer references literal `dvp` at 0x93e52d;
  0x5afbb72 supplies Bridge2 +0x60 to 0x5281fd0. At 0x44e70ce the
  root visitor supplies the same offset as entry 2, descriptor 0x648c9d0,
  whose +0x18 relocation resolves to 0x450e330. Slot 8 and parent 15-child
  ordering are established by the preceding bridge-scalars packet.
- 0x450e341 loads count at +0x18. 0x450e3c0..0x450e412 derives the two
  physical ranges from capacity (+0), data (+8), head (+0x10), count (+0x18).
  0x450e42a advances records by 0x50. The loop builds descriptors in suffix,
  then prefix order. 0x450e482..0x450e4ce supplies the descriptor sequence as
  group 0 and one count descriptor as group 1 to 0x41ae280.
- The checkpoint sequence writer 0x5281fd0 independently derives these same
  ranges at 0x5281ff1..0x528205e; its two loops call 0x5305ca0 at
  0x5282120 / 0x528217e and advance by 0x50. This establishes checkpoint
  iteration order, not decoding or timestamp/enum representations.
- Descriptor 0x648e240 reaches record visitor 0x3d3bc50. It supplies record
  +0 to child 0 and record +0x10 to child 1, invoking 0x41ae280.
  That helper requires TWO children, reuses destination child 0 for the
  complete first descriptor sequence, then child 1 for the second sequence.
  Destination pointers do not advance per element. Sentinel construction
  (+0x20) precedes visitation (+0x18), and status !=4 stops traversal.
- Record child 1 descriptor 0x64798d8 reaches 0x44e7f20, which orders payload
  offsets 0, 8, 0x38, 0x10, 0x18. Its helper 0x41ad070 requires FIVE children.
  Its loops select fixed destination offsets 0,24,48,72,96. Only children
  0,1,3,4 are claimed here. Their descriptors resolve to the unchanged-qword
  appender 0x14199b0 and 32-byte appender 0x141bb50.
- Both appenders use inline stores only when remaining capacity is strictly
  greater than their width; exact fit uses the fallback at GOT 0x64df4a8.
  This packet does not newly prove that fallback or allocator behavior.
- The allocation size guard at 0x450e348..0x450e368 rejects overflow and
  16*n > 0x7ffffffffffffff8. Valid fixture/domain rejection in check.py is
  a harness constraint, not a claim that the target validates arbitrary
  corrupt deque headers.

## Overlap and evidence provenance

Consulted catalogue seed-candidates (no inferred reference-address seeds),
original FDEs, the prior bridge-scalars, Bridge2 rmp-state-serialize and
rmp-exchange-quantity-subtrees packets. The earlier
RE-009-i3923-abci-relocations-wave2-115 registers 0x450e330 call relocations;
it does not provide this named checkpoint-to-stream layout/order proof.
Repository README searches for 0x450e330 and 0x3d3bc50 found no prior semantic
packet. No shared registry or prior evidence was edited.
`source-hashes.json` pins the static helper implementations used here.

## Reproduce

From repository root, offline:

```sh
python3 -B research/work-items/RE-009-i3929-integration-leaves-dvp-fold-order/check.py
(cd research/work-items/RE-009-i3929-integration-leaves-dvp-fold-order && sha256sum -c MANIFEST.sha256)
```

`capture.py` regenerates native.json and observations.txt from the exact ELF
using Python, pyelftools and Capstone; it executes no captured instructions.
Tools: Python 3.12.3, pyelftools 0.33, Capstone 5.0.7, GNU objdump 2.42.
The checker executes only independently authored Python models.

Actual `offline-log.txt`: 12 FDE-contained windows, 36 changed-byte
rejections, six relocation controls, direct call/RIP joins, and 1,633 valid
empty/full/wrapped deque shapes against a separate modular-index oracle.
Controls include poisoned omitted fields, physical-order and sorting
substitutions, child swaps, count endian reversal, six allocation-size
boundaries and five invalid synthetic-domain cases. The example bytes are
synthetic preimages, not target runtime outputs. A complete subtree digest
is deliberately not fabricated from these partial leaves.

`make reproduce` passed. `make doctor` and `make verify` logs are under
work/worker48-*.log; their final status is recorded in validation.txt.
Full suite/catalogue belong to the coordinator. A controller heredoc
initially failed with no space left on device before remote execution;
quoted-command file writes succeeded. No target check was bypassed.

## Assumptions and remaining gaps

Assumes valid materialized deque state, successful earlier visits and
allocations, fresh subtree construction, successful appends and finalization,
and no intervening mutation. All nonempty elements must have compatible
nested shapes; timestamp/enum visit failures can prevent later leaves.
Timestamp child [8,2,0,0] and enum child [8,2,0,1,2] are unresolved here;
the former reaches 0x141b1e0, which transforms calendar storage, so raw
16-byte copying would be wrong. Payload names, checkpoint decode/defaults,
empty-child finalization, complete dvp digest, dvs and real H/H+1 replay
parity remain open. No full identity or acceptance credit is requested.
Engine sample leaf replacement is still unwarranted because it lacks this
state. Next: recover timestamp normalization and enum mapping for complete
dvp preimages.
