# RE-009 #115: HashSignatureTracker visit_seq copies that call the htm map drop out of line

Issue #3923, lane abci-p03. Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The captured node was only read, never executed.

## Result

**2 new windows, 3,980 bytes (`0x2ff1ad0`, `0x2ff22a0`, 1,990 bytes each). Both are equal to the compiled body outside
relocation fields (1,834 bytes outside relocation fields each, 3,668 together; 3,689 bytes raw-equal). Neither window is
raw-equal.** Owner `abci` (own type, see the abci-shared notes and owners.json).

Both are the derived `HashSignatureTracker` `Visitor::visit_seq` over a byte string with the rmp-serde error type
(`SeqDeserializer<Copied<Iter<u8>>, rmp_serde::decode::Error>`), the same source as `0x186a120`/`0x186a990`
([RE-001-node115-foundation-map-drop-visit-seq](../RE-001-node115-foundation-map-drop-visit-seq/)) and `0x483ea30`/`0x483f2a0`
([RE-009-node115-abci-hst-visit-seq-variant](../RE-009-node115-abci-hst-visit-seq-variant/)). Each names its struct with its own
text (`struct HashSignatureTracker with 6 elements`). `<AbciDigest>` and `<L1Hash>` compile to the same code, so the type
parameter is not told apart.

## What differs from 0x186a120

Observed in #115 (disassembly, offline.log via replay.py): where `0x186a120` (2,150 B) drops the `htm: L1Map<u64, HeightTime>`
it has read with an inlined `BTreeMap::drop` loop over `dying_next` (`0x2447f90`), `0x2ff1ad0` calls `0x392ea10`, an
out-of-line `BTreeMap<u64, HeightTime>` drop. All other calls are the same kinds (row drop `0x3d838a0`, tracker drop `0x3020da0`).

## Harness change

The harness is the foundation packet harness with one call removed from `exercise_all`: `drain_one::<u64, HeightTime>(b)`.
That call gave `dying_next::<u64, HeightTime>` a second caller, which made `BTreeMap<u64, HeightTime>::drop` small enough to be
inlined. Without it the drop stays out of line, as in this codegen unit of #115. It is a build device, not a claim about which
node code consumes the map. The build uses 8 codegen units (`bash build.sh OUT 8`); 12 units give the same body size
(not logged), 16 and 24 units give 2,006 bytes.

Negative controls in [offline.log](offline.log): the unchanged foundation harness at 8 units gives 2,150-byte bodies (681/682 equal
bytes, no match); this harness at 16 units gives 2,006 bytes (699/702 equal bytes, no match). Two builds of this harness in
different directories both match.

## Limits

* Callee bodies are not all compared (records.json, `"equal": false` for `BTreeMap<u64, HeightTime>::drop` and
  `drop_in_place::<(u64, HashHardQuorum<_>)>`, `null` for the allocator and `_Unwind_Resume`). Only the calls are checked.
* Other family members (`0x1ef3000`/`0x1f8c2f0` 9,838 B, `0x4000c30`/`0x40fd150` 9,410 B, `0x404c260`) stay open.
* No gate changes.

## Reproduce

```
bash build.sh WORK/a 8
bash build.sh WORK/b 8
python3 -B replay.py --write WORK/a WORK/b
python3 -B replay.py
python3 -B control.py WORK/a
python3 -B register.py
python3 -B -m unittest tests/test_abci_hst_visit_seq_map_drop_call_115.py
```
