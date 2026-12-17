# RE-009 #3923 · `L1Map::split_off` and the per-round drops of apply_block

Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Question: what do both `apply_block` copies call to cut a height-keyed map in two, and
what do they drop per round?

## Result

8 complete FDE bodies, 5,594 bytes, are relocation-qualified with every relocation field
bound. Two are first-party map logic, `L1Map::split_off` (2,723 bytes), registered as
`foundation`. The other six are an alloc generic and compiler glue with a `dependency` tag.
**The first-party abci count does not change, and no gate changes.**

| Role | #115 bodies | Bytes | Outside relocations |
| --- | --- | ---: | --- |
| `L1Map::split_off`, first copy | 0x2dd1b80 | 1,333 | 1,253/1,253 |
| `L1Map::split_off`, second copy | 0x4de5ad0 | 1,390 | 1,310/1,310 |
| `VecDeque::partition_point` | 0x24c4720 | 226 | 226/226 |
| round drop, first copy | 0x2dfa610 0x2ab57f0 | 2 x 511 | 423/423 |
| round drop, second copy | 0x5a4df00 0x4f33990 0x56366a0 | 3 x 541 | 449/449 |

0x2dfa610, 0x5a4df00 and 0x56366a0 are reached only from `apply_block` and are owned by
`abci`. The rest are owned by `foundation`.

0x24c4720 was registered by another packet (window node115-fde-deptwin-24c4720) while this
one was being pushed, and that window stands. This packet registers the other 7 (5,368 bytes).

## Observations

- Rows are 40 bytes, a `u64` key and a 32-byte value.
- `split_off` cuts a ring at the first key that is not below the argument, and a tree with
  `BTreeMap::split_off`. It then demotes a tree below 32 rows to a ring, first in the part
  that stays and then in the part returned.
- The `split_off` copies differ in unwinding: the second has more cleanup code.
- The round drops free two vectors with 0x68-byte fields and the executed rows of the
  round. The drop it calls cannot unwind in the first copy and can in the second.
- One panic `Location` is promoted by ThinLTO and lives in another object of the probe.
  `record.py` follows it by symbol name and compares `btree/map.rs:1569:44` by content.

## Inferences and unknowns

- The name `split_off` and the source shape are inferred. Other source with the same effect
  is possible.
- 0x2dd0b50 (1,582 B) and 0x4de4a60 (1,594 B) look like the same function with the
  partition search inlined. They are **not** matched and stay open: the closest build of the
  latter has its size but orders three `xor` instructions differently.
- Whether the two 0x68-byte vectors of the round share an element type is unknown. The field
  meanings are unknown too.
- `callee_body_equal` in compiled.json is false for the stand-in outcome drop 0x230f410, for
  the opaque drops 0x2309b80, 0x5b1d0f0, 0x22fc4b0 and 0x5b0d830, for `NodeRef::split_off` (0x1cd0ee0, 0x4ca3ca0) and for
  `dying_next` (0x2444fa0, 0x51e06d0), whose compiled copies have another size. Those calls
  are bound by symbol only.
- It is null for the two map drops (0x2dd7d70, 0x4de6de0) and the ten vector drops called by
  the round drops, because the probe object has no separate body under that name. Those
  callees were not compared here either.
- The match uses sixteen code generation units. The real unit layout is unknown. LSDA and
  unwind metadata are not compared.

## Windows without credit

0x5a4df00 (541 bytes) no longer has a registry window. Its body equals a registered one outside the
relocation fields, but its calls reach other copies of the callees. One source body takes credit for
one set of destinations only (see `RE-001-node115-shared-source-rule-h-census`). The comparison
above stays valid.

## Evidence

- Change types: non-ui
- Proof of change: 7 bodies with no earlier window and one registered in parallel, compared in [compiled.json](compiled.json).
- Test results: [test_abci_history_split_off_115.py](../../../tests/test_abci_history_split_off_115.py)
- Runtime logs: [offline.log](offline.log), rustc 1.95.0. No captured code was run.
- Controls, all rejected: demotion below 31 rows, the key kept in the lower half, the upper
  half not demoted, the halves demoted in the other order, rows dropped from offset 0, and an
  outcome drop that may unwind in the first copy. Each body also rejects an opcode mutation
  and, where it has relocations, detects a destination mutation.

## Reproduce from repository root

```bash
python3 -B research/work-items/RE-009-node115-abci-history-split-off/record.py --out work/history-split-off
python3 -B -m unittest tests/test_abci_history_split_off_115.py
(cd research/work-items/RE-009-node115-abci-history-split-off && sha256sum -c MANIFEST.sha256)
```

Pass --write to regenerate bodies.bin and compiled.json.
