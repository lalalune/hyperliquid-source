# RE-009 #3923: data and vtables that the abci inventory functions refer to

- Component: `abci`. Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
- Claim status: observation for addresses, sections, relocations, Location files and reference counts. Inference for
  the kind `vtable`, which rests on word layout. No data is compared with rebuilt data here; no window or gate changes.

## Question

Which data must be reproduced along with the 2,639 functions of the
[abci inventory v2](../RE-009-node115-abci-inventory-v2/README.md), and how much of it does a registered data window cover?

## Method

[data.py](data.py) and [coverage.py](coverage.py) are the scripts of
[RE-006-i3915-orderbook-data-inventory](../RE-006-i3915-orderbook-data-inventory/README.md) with the input changed to every
row of `inventory.tsv` in inventory v2. [locations.py](locations.py) groups the panic Locations of `data.tsv` by the
file they name. All three outputs are in [offline.log](offline.log).

## Result

The 2,639 functions refer to 3,302 distinct data addresses ([data.tsv](data.tsv), with the number of referring functions).
The coverage column of [coverage.tsv](coverage.tsv) is a snapshot of `research/data-windows/*.json` at main `62695bb74d`
plus the 78 Expected vtables of [RE-009-node115-abci-expected-vtables](../RE-009-node115-abci-expected-vtables/README.md).

| Section | Kind | Addresses | Covered by a data window |
| --- | --- | ---: | ---: |
| `.rodata` | constant or text | 1,537 | 151 |
| `.data.rel.ro` | vtable | 1,497 | 17 |
| `.data.rel.ro` | panic `Location` | 191 | 58 |
| `.data.rel.ro` | pointer table | 64 | 0 |
| `.data` | other | 11 | 0 |
| `.bss` | other | 2 | 0 |

The vtables have 1,449 distinct methods (1,314 of them inventory functions) and 595 distinct drop functions. The
[vtable census](../RE-009-node115-abci-vtable-census/README.md) selects tables by slot owner (1,356 tables with an abci
slot); this list selects them by referring function. Many are two-method state-root visitor descriptors of the
RE-002-node115-elf-root-* packets.

Only 17 of the 78 registered abci `Expected` vtables appear here. The other 61 are referenced only by functions outside
inventory v2 (generic serde error paths), so the data inventory does not list them.

**Locations.** All 54 referenced Locations that name `l1/src/abci/*` are covered by data windows (RE-009-node115-abci-locations).
The 133 open Locations name dependency files (serde_json 37, rayon 21, rmp-serde 17, sysroot core/std/alloc 31,
rayon-core, serde_core, chrono, revm-bytecode) or first-party files of other components (`l1/src/qtys`, `exchange`,
`evm`, `books`, `oracle`, `dex_registry`, `spot_meta`, `node/src/hl_node.rs`). They are not abci data.

## What this means for the abci gate

- Data still open that is abci-owned: the state-root visitor descriptor vtables. Their size and alignment words can
  be paired with compiled stand-in types (RE-002-node115-elf-root-visitors), but those layouts were written from the
  descriptor words, so such a pairing confirms and does not predict. This packet does not register them.
- `.rodata` constants: 1,386 are open. Many are format pieces and literals of dependency code inlined into abci
  functions; their owners are not decided here.

## Reproduce

```sh
python3 research/work-items/RE-009-node115-abci-data-inventory/data.py
python3 research/work-items/RE-009-node115-abci-data-inventory/coverage.py
python3 research/work-items/RE-009-node115-abci-data-inventory/locations.py
python3 tools/run_tests.py --only test_abci_data_inventory_115.py
```

`data.py --write` and `coverage.py --write` regenerate the tables; the coverage column is a snapshot and later registry
changes are counted on stderr.
