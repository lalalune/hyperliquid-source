# RE-009 #3923 · executed-row glue and L1Map helpers behind the owned abci bodies

Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Question: what are the unregistered callees of `apply_block`,
`engine_end_block_root` (0x2d25620) and the action-status bodies (0x22ec9b0,
0x54848e0, 0x54851a0)?

## Result

48 complete FDE bodies, 5,280 bytes, are relocation-qualified, with every
relocation field bound. 44 are compiler glue or alloc generics and carry a
`dependency` tag. The four reverse iterators (296 bytes) are `L1Map` logic and
are registered as `foundation`. **The first-party abci count does not change,
and no gate changes.** The calling bodies stay open.

| Role | #115 bodies | Bytes each |
| --- | --- | ---: |
| drop a head word plus `Vec<Slot>` | 0x29e6a60 0x2de8030 0x57db900 0x5a45510 | 226 |
| `vec::Drain<Slot>::drop` | 0x5820980 | 257 |
| drop `Executed` | 0x2932490 0x2c9b9d0 0x53db880 0x56374e0 | 513 |
| drop `Result<Executed, Error>` | 0x2c820a0 0x5620aa0 | 19 |
| the same with the row glue inlined | 0x22f99b0 | 224 |
| `L1Map` reverse iterator step | 0x2666c80 0x2666cd0 0x4e2a4e0 0x4e2a530 | 74 |
| drop `L1Map<20-byte key, 16-byte value>` | 25 copies, with 0x2779400 | 43 |
| free a 0x27a8-byte box | 7 copies, with 0x2c86fc0 | 62 |

## Observations

- `Slot` is 112 bytes, 16-byte aligned (empty `Drain` pointers are 0x10), and
  starts with a `u16`. The value 0x1a2 means nothing is dropped, so the error has
  0x1a2 codes and the slot is `Option<Error>`.
- `Executed` has 15 arms tagged by its first byte and 0xf marks the error arm of
  the result. All 13 jump-table entries agree with the compiled table in each
  of the five bodies: arms 0 and 1 hold `Vec<Slot>`, 3 an 8-byte-element vector,
  4 and 5 a `Slot`, 12 a `Vec<String>`; 2 and 6 to 11 drop nothing.
- The outcome row of
  [RE-001-node115-foundation-zip](../RE-001-node115-foundation-zip/README.md), which
  [apply_block stores per round](../RE-009-node115-abci-round-outcome-map/README.md),
  has the same arms with `String` in place of `Error`.
- 0x2d25620 calls the two 74-byte iterators at 91 sites. Rows are 40 bytes with the
  value at +8, and the tree callee uses nodes of eleven 32-byte values and eleven
  8-byte keys (parent 0x160, length 0x1c2, edges 0x1c8).
- The glue at 0x2779400 shows only a 40-byte deque row. Its tree callee uses
  parent 0xb0 and edges 0x198: eleven 16-byte values, then eleven 20-byte keys.

## Inferences and unknowns

- Inferred: stored outcomes are executed rows with each error rendered as text.
  The conversion itself was not traced here.
- A first model of 0x2779400 used a `u64` key and 32-byte value. Its 43 bytes matched
  too; only the callee's node offsets rejected it. `record.py` therefore compares
  node offsets for both map roles. Twelve bodies with the same 43 bytes but another
  tree layout are excluded, as are four box copies whose value drop has another size.
- `Error` and `Wide` are opaque. Their drops (0x2308120, 0x5b1b250, 0x57e1600,
  0x5630000, 0x2c94f00, 0x2931e00, 0x53db290; 0x2c881e0, 0x18802e0, 0x1d990c0,
  0x4854da0) are open. Arm payloads without drop glue, names, and the meaning of the
  map keys are unknown.
- `src/node115-base/src/l1_map.rs` has no `DoubleEndedIterator`; the probe adds it.
- LSDA and unwind metadata are not compared.

Windows whose direct callers are all abci bodies (`called_by_abci_only`) are owned by
`abci`, the rest by `foundation`.

## Evidence

- Change types: non-ui
- Proof of change: 48 bodies with no earlier window, compared in [compiled.json](compiled.json).
- Test results: [test_abci_executed_rows_115.py](../../../tests/test_abci_executed_rows_115.py)
- Runtime logs: [offline.log](offline.log), rustc 1.95.0. No captured code was run.
- Controls, all rejected: an 8-byte aligned error, one error code fewer, a 24-byte map
  value, and row arms 3 and 12 swapped. Each body also rejects an opcode mutation and
  detects a destination mutation.

## Reproduce from repository root

```bash
python3 -B research/work-items/RE-009-node115-abci-executed-rows/record.py --out work/executed-rows
python3 -B -m unittest tests/test_abci_executed_rows_115.py
(cd research/work-items/RE-009-node115-abci-executed-rows && sha256sum -c MANIFEST.sha256)
```

Pass --write to regenerate bodies.bin and compiled.json.
