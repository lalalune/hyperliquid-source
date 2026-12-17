# RE-009 #3923 · round-outcome map conversions in both apply_block copies

Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Question: which functions convert the per-round outcome map between its ring and tree
forms, and does the second `apply_block` copy (0x5a04e40, 0x5a06600) use the same map?

## Result

35 complete FDE bodies, 14,418 bytes, are relocation-qualified with every relocation
field bound. One is first-party map logic: `L1Map::insert` at 0x4dd0010 (1,289 bytes,
1,205/1,205 outside relocations), registered as `foundation`. The other 34 are alloc
generics or compiler glue over `(u64, Bundle)` or executed-row slots and carry a
`dependency` tag. **The first-party abci count does not change, and no gate changes.**
32 bodies are reached only from `apply_block`.

| Role | #115 bodies | Bytes |
| --- | --- | ---: |
| `L1Map::insert`, second copy | 0x4dd0010 | 1,289 |
| tree to rows, first copy | 0x2372650 | 926 |
| ring to rows, first copy | 0x23729f0 | 1,008 |
| sorted-dedup iterator drop, first copy | 0x1c5b790 | 261 |
| pair drop, one codegen shape | 0x2302b90 0x5b13cb0 0x1c55900 | 3 x 96 |
| tree to rows, second copy | 0x5b98a90 | 776 |
| ring to rows, second copy | 0x5b759a0 | 597 |
| `BTreeMap::from_iter`, second copy | 0x515f660 | 462 |
| `bulk_push`, second copy | 0x4d016b0 | 2,433 |
| sorted-dedup `next`, drop, peeked drop | 0x4d5f920 0x4c30d10 0x4c2cd40 | 571, 236, 188 |
| ring drop, its slice guard, ring search | 0x5859480 0x57e0c40 0x57fb600 | 674, 298, 289 |
| tree iterator drop and guard | 0x52545b0 0x51bfa60 | 307, 293 |
| pair iterator drop | 0x59d35b0 0x59ce6e0 | 2 x 374 |
| pair vector glue, vector drops | 0x5b161e0 0x5b4dae0 0x5b4f1c0 | 183, 2 x 126 |
| bundle drop, pair drop | 0x4dec130 0x4c2a570 0x51b63e0, 0x594c730 0x57da4e0 0x4c2afc0 0x594c7e0 | 7 x 173 |
| `IntoIter<Vec<Slot>>` drop, `Vec<Slot>` drop | 0x2825a30 0x59ce450, 0x2324d70 0x5b4f0f0 | 2 x 436, 2 x 128 |

## Observations

- Both copies convert the same 64-byte row, a `u64` key with a 56-byte bundle of 32
  opaque bytes and one `Vec` of 64-byte outcomes. The leaf layout is the same.
- The copies differ in unwinding. The outcome drop 0x230f410 cannot unwind in the first
  copy. 0x5b232a0 in the second can, so every container there has cleanup paths.
- `insert` demotes a tree below 32 rows with 0x5b98a90, promotes a ring of at least 64 rows
  with 0x515f660 on a miss, inserts, and returns the old value or `None`.
- Both of its bounds panics use one `Location`, `base/src/l1_map/entry.rs:64:17`, so the
  occupied and vacant paths share one accessor. Relocation masking hides this; an earlier
  probe with two accessors matched every other byte. `record.py` now checks it.
- 0x2481850, registered earlier as the tree iterator's drop guard, is also the body of
  `IntoIter::drop`. With a drop that cannot unwind the two compile to the same bytes, and
  0x2372650 calls it in the second role.
- `apply_block` also holds `IntoIter<Vec<Slot>>` buffers, one per copy.

## Inferences and unknowns

- Name and source shape of `insert` are inferred. The tree result must not be live across
  the ring insertion. With the `insert_entry` of `src/node115-base/src/l1_map.rs` the body is
  1,301 bytes; keeping the two results apart gives the 1,289 bytes of #115. Other source
  with the same effect is possible, and that crate was not changed.
- 0x5b14e00 (183 B) matched only a discarded probe and is left open.
- `callee_body_equal` in compiled.json compares the probe's own callee with the #115
  destination where the probe has it under that name. It is false for stand-in drops
  (0x230f410, 0x2308120, 0x5b1b250, and 0x5b232a0 as called by 0x5b13cb0) and for
  compiled copies of 0x231e050, 0x51e62a0 and 0x51ef230 that differ (the last keeps a
  leaf capacity assertion). Those calls are bound by symbol only.
- The match depends on the code generation unit split: three units for the first copy,
  sixteen for the rest. The real unit layout is unknown.
- The meaning of the 32 bytes in the bundle is unknown. LSDA and unwind metadata are not
  compared.

Three bodies were registered by other packets while this one was being pushed, and those
windows stand: 0x5b13cb0 and 0x57fb600 in RE-001-node115-upper-twins-5, 0x5b759a0 in
RE-001-node115-alt-l1map-rows. This packet registers the other 32 (13,436 bytes).
Windows reached only from `apply_block` are owned by `abci`. `insert` and the two
shared bodies are owned by `foundation`.

## Evidence

- Change types: non-ui
- Proof of change: 32 bodies with no earlier window and three registered in parallel, compared in [compiled.json](compiled.json).
- Test results: [test_abci_outcome_map_conversions_115.py](../../../tests/test_abci_outcome_map_conversions_115.py)
- Runtime logs: [offline.log](offline.log), rustc 1.95.0. No captured code was run.
- Controls, all rejected: a 24-byte bundle head, a signed key, no other vector type in the
  crate, an outcome drop that may unwind in the first copy, a tree result live across the
  ring insert, promotion at 63 rows, demotion below 31, and one error code fewer. Each
  body also rejects an opcode mutation and, where it has relocations, detects a destination
  mutation.

## Reproduce from repository root

```bash
python3 -B research/work-items/RE-009-node115-abci-outcome-map-conversions/record.py --out work/outcome-map
python3 -B -m unittest tests/test_abci_outcome_map_conversions_115.py
(cd research/work-items/RE-009-node115-abci-outcome-map-conversions && sha256sum -c MANIFEST.sha256)
```

Pass --write to regenerate bodies.bin and compiled.json.
