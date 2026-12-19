# RE-002 #11389 · Buffered-content L1Map readers with sixteen-byte rows (vendored-crates part 5)

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component foundation, dependency vendored-crates (serde 1.0.229). Partial: three functions.

## Result

**3 functions, 4,572 bytes match** outside relocation fields (4,178 bytes raw-equal), from 2 compiled bodies:

| ELF start | Bytes | Raw-equal | Function |
|---|---:|---:|---|
| 0x1fb6f30 | 1,533 | 1,387 | `ContentDeserializer<E>::deserialize_any` with the `L1Map` row visitor |
| 0x1fbdc20 | 1,506 | 1,397 | the same for the other error type |
| 0x568b0a0 | 1,533 | 1,394 | same body as 0x1fb6f30 |

Raw numbers are in [offline.log](offline.log); records are in [census.json](census.json), bodies in `bodies.bin`.

## Source

The harness is a copy of [RE-002-node115-deps-wave-requests](../RE-002-node115-deps-wave-requests/), which already
matched the same function with 32-byte rows (`L1Map<Address, u64>`, 0x1fb1f90 and 0x1fbb2e0). Changes:

* `vote.rs`: a second enum `BridgeFlags` with the variants of `BridgeChange`, whose row variant holds
  `L1Map<Index, bool>` (sixteen-byte rows, no drop glue), reached from a new `VoteGlobalAction::BF` variant. The `ww`
  and `xx` variants hold `L1Map<Index, bool>` as in the action-wire source (`src/node115-alt-trading-action-deserialize`).
* `lib.rs`: `walk::rows::<Index, bool>`, a second, never-inlined consumer of the B-tree. Without it the build keeps
  the `L1Map` drop as a call and the readers are 1,352 and 1,380 bytes; with it the drop walk is inlined into
  the error path as in #115, and both bodies are equal outside relocations.
* `census.py`: window prefix `node115-vendored-p05-content-rows-`; one build at 32 codegen units.
* `build.sh`: 32 codegen units only.

## Observed, inferred, unknown

* Observed: equal length and equal bytes outside the masked PC32, PLT32 and GOTPCREL fields for each function; complete
  `.eh_frame` FDEs; panic locations point into vendored serde. Two clean builds give the same bodies.
* Observed: the #115 callers of 0x1fb6f30 and 0x1fbdc20 are `deserialize_newtype_struct` functions (0x2122170 and
  0x21259c0); the row visitors they call (0x27d86e0/0x27a2e40 and 0x2815bf0/0x278f730) read sixteen-byte rows, and the
  L1Map drop 0x21d6610 frees `cap * 16` bytes with no per-row drop.
* Inferred: the #115 rows are sixteen bytes of plain data. `(Index, bool)` is a stand-in with that layout; the
  real key and value types and the action that holds the map are not identified.
* Not covered: the readers with `SmallMap` visitors in the same range (0x1fb3ab0, 0x1fc14d0, 0x1fc6bb0, 0x1fc85d0).

## Reproduce

```sh
bash research/work-items/RE-002-node115-vendored-p05-content-rows/build.sh work/cr1
bash research/work-items/RE-002-node115-vendored-p05-content-rows/build.sh work/cr2
python3 research/work-items/RE-002-node115-vendored-p05-content-rows/census.py --write work/cr1 work/cr2
python3 research/work-items/RE-002-node115-vendored-p05-content-rows/census.py
python3 tools/run_tests.py --only tests/test_vendored_p05_content_rows_115.py
```

New text and the harness changes are MIT; the copied harness keeps the licence of its source packet.
