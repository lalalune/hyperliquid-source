# RE-009 #3923 · tree insertion behind the round-outcome map

Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Question: which code stores a new round bundle in the tree form of the outcome map, and why
did earlier probes compile it differently?

## Result

5 complete FDE bodies, 8,836 bytes, are relocation-qualified with every relocation field
bound. Four are new windows (8,441 bytes). **All of them are alloc and core library code and
carry a `dependency` tag; none counts as first-party abci.** All are reached only from
`apply_block`. No gate changes.

| Role | #115 body | Bytes | Outside relocations |
| --- | --- | ---: | --- |
| `VacantEntry::insert_entry`, first copy | 0x26ddc70 | 395 | 351/351 |
| leaf `insert_recursing`, first copy | 0x1ca1b90 | 3,907 | 3691/3691 |
| drop of a vector of bundles | 0x5b14e00 | 183 | 171/171 |
| `VacantEntry::insert_entry`, second copy | 0x51ef230 | 395 | 351/351 |
| leaf `insert_recursing`, second copy | 0x4c71540 | 3,956 | 3732/3732 |

0x51ef230 already has the window `node115-deps-wave-copies-51ef230`, so it is not registered
again. This packet binds its calls.

## Observations

- The tree maps `u64` to a 56-byte bundle: 32 plain bytes and a vector of 64-byte outcomes.
- #115 calls the allocator as `_rjem_malloc`. Earlier probes called a function named `malloc`.
  LLVM knows that name and assumes that its result has no alias, so it folds the length of a new
  leaf and removes the capacity check. With the #115 name the check stays, as in the target.
- This explains the note in `RE-009-node115-abci-outcome-map-conversions` that 0x51ef230 "keeps
  the leaf capacity assertion that the compiled copy folds".
- In the first copy the outcome drop cannot unwind (3,907 bytes). In the second it can (3,956).

## Inferences and unknowns

- The bundle fields and all names are inferred from layout. The outcome type is the one
  modelled in the earlier round packets.
- The `first` probe uses a stand-in for the outcome drop (`release_item`). compiled.json gives
  `callee_body_equal` false for 0x5b232a0, which is bound by symbol only.
- `callee_body_equal` is null for the bundle and pair drops 0x26ab2b0, 0x1c55900, 0x51b63e0 and
  0x4c2afc0: the probe objects have no separate body under those names, so these calls are also
  bound by symbol only. Earlier packets match the four bodies themselves.
- The real code generation unit layout is unknown. LSDA and unwind metadata are not compared.

## Evidence

- Change types: non-ui
- Proof of change: four bodies with no earlier window, compared in [compiled.json](compiled.json).
- Test results: [test_abci_outcome_map_insert_115.py](../../../tests/test_abci_outcome_map_insert_115.py)
- Runtime logs: [offline.log](offline.log), rustc 1.95.0. No captured code was run.
- Controls, all rejected: `malloc` as the allocator name (two bodies), a 24-byte bundle head, a
  16-byte key, and each copy with the other copy's unwind behaviour. Each body also rejects an
  opcode mutation and detects a destination mutation.

## Reproduce from repository root

```bash
python3 -B research/work-items/RE-009-node115-abci-outcome-map-insert/record.py --out work/map-insert
python3 -B -m unittest tests/test_abci_outcome_map_insert_115.py
(cd research/work-items/RE-009-node115-abci-outcome-map-insert && sha256sum -c MANIFEST.sha256)
```

Pass --write to regenerate bodies.bin and compiled.json.
