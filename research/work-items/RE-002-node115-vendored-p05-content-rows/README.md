# RE-002 #11389 · Buffered-content L1Map readers with 16-, 21- and 33-byte rows (vendored-crates part 5)

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component foundation, dependency vendored-crates (serde 1.0.229). Partial: nine functions.

## Result

**9 functions, 13,794 bytes match** outside relocation fields (12,611 bytes raw-equal), from 6 compiled bodies.
All are `ContentDeserializer<E>::deserialize_any` with the `L1Map` row visitor; the two shapes (1,5xx bytes with
or without `push rbp`) are the two error types of the buffered enum reader.

| ELF start | Bytes | Raw-equal | Rows |
|---|---:|---:|---|
| 0x1fb3ab0 | 1,526 | 1,416 | 21 bytes, stand-in `(Address, bool)` |
| 0x1fb6f30 | 1,533 | 1,387 | 16 bytes, stand-in `(Index, bool)` |
| 0x1fbdc20 | 1,506 | 1,397 | 16 bytes, stand-in `(Index, bool)` |
| 0x1fc14d0 | 1,539 | 1,393 | 33 bytes, stand-in `(Hash, bool)` |
| 0x1fc6bb0 | 1,553 | 1,407 | 21 bytes, stand-in `(Address, bool)` |
| 0x1fc85d0 | 1,512 | 1,403 | 33 bytes, stand-in `(Hash, bool)` |
| 0x5688e50 | 1,539 | 1,400 | same body as 0x1fc14d0 |
| 0x5689bb0 | 1,553 | 1,414 | same body as 0x1fc6bb0 |
| 0x568b0a0 | 1,533 | 1,394 | same body as 0x1fb6f30 |

Raw numbers are in [offline.log](offline.log); records are in [census.json](census.json), bodies in `bodies.bin`.

## Source

The harness is a copy of [RE-002-node115-deps-wave-requests](../RE-002-node115-deps-wave-requests/), which already
matched the same function with 32-byte rows (`L1Map<Address, u64>`, 0x1fb1f90 and 0x1fbb2e0). Changes:

* `vote.rs`: three enums `BridgeFlags`, `BridgeAddressFlags` and `BridgeHashFlags` with the variants of
  `BridgeChange`, whose row variant holds `L1Map<Index, bool>`, `L1Map<Address, bool>` or `L1Map<Hash, bool>`
  (16-, 21- and 33-byte rows, no drop glue), reached from new `VoteGlobalAction` variants `BF`, `BA` and `BH`. The `ww`
  and `xx` variants hold `L1Map<Index, bool>` as in the action-wire source (`src/node115-alt-trading-action-deserialize`).
* `lib.rs`: `walk::rows` for the three row types, a second, never-inlined consumer of the B-tree. Without it the build keeps
  the `L1Map` drop as a call and the readers are 1,352 and 1,380 bytes; with it the drop walk is inlined into
  the error path as in #115, and both bodies are equal outside relocations.
* `census.py`: window prefix `node115-vendored-p05-content-rows-`; one build at 32 codegen units.
* `build.sh`: 32 codegen units only.

## Observed, inferred, unknown

* Observed: equal length and equal bytes outside the masked PC32, PLT32 and GOTPCREL fields for each function; complete
  `.eh_frame` FDEs; panic locations point into vendored serde. Two clean builds give the same bodies.
* Observed: the #115 callers of 0x1fb6f30 and 0x1fbdc20 are `deserialize_newtype_struct` functions (0x2122170 and
  0x21259c0). The #115 L1Map drops called on the error paths (0x21d6610, 0x21d5f70, 0x21dbfd0) free `cap * 16`,
  `cap * 21` and `cap * 33` bytes and have no per-row drop: the rows are plain data with byte alignment for 21 and 33.
* The registry labels of the row visitors that 0x1fb3ab0, 0x1fc14d0, 0x1fc6bb0 and 0x1fc85d0 call say
  `SmallMap MapVisitor` (foundation-smallmap-content-wave5); the reader bodies here are the `L1Map` ones.
* Inferred: `(Index, bool)`, `(Address, bool)` and `(Hash, bool)` are stand-ins with the observed row layouts.
  The action-wire source declares maps of exactly these three types; which #115 actions hold them is not identified.

## Reproduce

```sh
bash research/work-items/RE-002-node115-vendored-p05-content-rows/build.sh work/cr1
bash research/work-items/RE-002-node115-vendored-p05-content-rows/build.sh work/cr2
python3 research/work-items/RE-002-node115-vendored-p05-content-rows/census.py --write work/cr1 work/cr2
python3 research/work-items/RE-002-node115-vendored-p05-content-rows/census.py
python3 tools/run_tests.py --only tests/test_vendored_p05_content_rows_115.py
```

New text and the harness changes are MIT; the copied harness keeps the licence of its source packet.
