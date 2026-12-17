# RE-002 · Growth and wrap aliases in earlier queues

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
At `80dccff13` eight earlier Wave 20 Rust alloc IDs in
[L1Map pairs](../RE-001-node115-l1map-pairs/README.md) retained masked
relocations. The [replay](rebuild.py) applies all six relocations per
queue. Equality increases from 1,864 [unplaced bytes](source-code.bin)
to 2,031 of 2,031 [linked bytes](linked-code.bin) without a mask.
No code from the captured executable is run.

## Placement

Exclude all eight measured callers from the direct call census and
from the witness reader. Validate 67 dispatches and their call edges
against the earlier Rust 1.95.0 ThinLTO evidence. The scripts reuse
the [separate wrap census](../RE-002-node115-l1map-queue-cleanups-link/README.md).
Every candidate wrap matches its full memory-linked compiler section.
All prospective call sites belong to decoded FDEs.

* Four brackets each leave one new eight-byte GOT entry. The
  neighboring 254-byte entries between `0x454db50` and `0x454de60`
  have identical dispatch sections. Assign the new slot to the one
  with just one user of its dispatcher. The remaining entry has a
  multiply used dispatcher. Predict the earlier shared slot for this
  role in both regions. The disjoint witness at `0x24ba080` matches
  the compiler section and a 545-byte user calls both that queue and a
  295-byte tree. The 252-byte dispatch pair shares another slot.
* A second dispatcher for `0x4547210` follows the 10,761-byte user at
  `0x3bf6950` after alignment. It pairs this queue with a 295-byte
  tree. Use the preceding function's unique call to a 152-byte growth
  target. This user also references the same wrap and a 2,966-byte
  recursive tree. Check each predicted slot's referent against its
  named grow section excluding only that callee's compiler fields.
  This is a screening test and grants no new callee coverage.
* Four entries use the unique local wrap reached by disjoint queues
  with the same parent dispatch shape. Two others have just one
  remaining wrap without any outside users. The 268-byte dispatcher
  has a sibling 359-byte caller near the separate 1,308-byte caller
  of another 254-byte queue. Use that queue's wrap. For the 236-byte
  dispatcher use the wrap paired with a 644-byte tree by a 443-byte
  function. These are local role and layout hypotheses. They do not
  identify the original source types.
* Independently recheck 271-byte witnesses at `0x24b9e30`,
  `0x454cf00` and `0x57eddb0` for the bounds message, Location and
  shared panic slot. Check the payloads and relocated paths.

## Verification

Build all eight predictions before the unmasked comparisons. Check
16 GOTPCREL, 16 PLT32 and 16 PC32 fields and the unwind profiles.
Each one-byte shift fails. All 48 field perturbations by eight fail
in 51 bytes combined. All 89 alternate wrap controls fail in 362
bytes combined. [The report](linked-comparison.json) preserves the
controls separately from the placements.

```sh
p=research/work-items/RE-002-node115-l1map-queue-aliases-link
CARGO_BUILD_JOBS=2 python3 -B "$p/rebuild.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Two object sets reproduced all three outputs with `--objects`. A
separate check rebuilt each relocation and matched the original eight
IDs and source and target hashes. The witness exclusion check and
two focused collection tests passed. Six other queue assignments for
the 566-byte wrap layout remain unresolved here. No complete library
or compiler identity is established.
