# RE-002 #11390: B-tree insert for a one-byte enum key and boxed trait values (1 window, 3,092 B)

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Dependency rust-alloc, component foundation: standard library generic code instantiated for a
node map; not first-party credit.

| #115 extent | Size | Raw equal | Equal outside fields |
| --- | ---: | ---: | ---: |
| 0x1497040..0x1497c54 | 3,092 | 2,874 | yes (58 RIP-relative and rel32 fields) |

## Observations

- Only caller: 0x15a3b90, the base-crate log setup (log4rs pattern string
  `{d(%Y-%m-%d %H:%M:%S.%f)} {l} {f}:{L}`), which also reads the GOT slot of the crate-name
  Display at 0x153d710 (registered on main as node115-component-label-format-153d710).
- Node sizes: leaf 0xc8 (200 B), internal 0x128 (296 B). Length at +0xba, keys at +0xbc, and the
  first argument after the handle (the key) is stored there as one byte: K is one byte, V is 16 B.
- Every value drop goes through 0x148a950, the drop glue of a `Box<dyn _>` (call the vtable drop,
  then `_rjem_sdallocx` with size and align from the vtable); 0x148a270 drops a (K, V) pair.
- Panic Locations are node.rs 1232:35, 1299:36, 1027:9, 1876:5, 240:77, 694:9, 698:9 and
  map/entry.rs 416:46 (the split-root closure of `VacantEntry::insert_entry`), so this is
  `insert_recursing` with that closure inlined.

## Source (harness/src/main.rs, MIT)

`BTreeMap<CrateName, Box<dyn Debug>>` filled with `insert`, built with cargo release, ThinLTO,
overflow checks and the jemalloc 0.6.0 global allocator the node links. Scratch build notes (not
replayed, so no numbers are claimed): swapping K and V, a plain u8 key, or the system allocator
each gave a body of a different size; only a fieldless enum key with jemalloc gave the node size and
instruction sequence.

## Inferences and unknowns

- Inferred: the key is a fieldless enum (13 variants used as stand-in; the crate-name enum of
  0x153d710 also has 13 variants and lives in the same crate, but that is not proved). The trait
  of the boxed values is unknown (any trait gives the same drop glue). Dyn Debug is a stand-in.
- Relocation fields were compared through their referents, read from #115 and from the linked
  probe: memmove and memcpy imports by name; sysroot panic helpers by equal bodies; jemalloc
  `_rjem_malloc` and `_rjem_sdallocx` by the registered #115 windows at the slot targets (their
  bodies differ from the probe copy); Locations by path, line and column; literals by text with
  the length from the code; both drop glues by equal bodies; `_Unwind_Resume` by PLT name.

## Reproduce

```sh
python3 -B research/work-items/RE-002-node115-crate-map-insert/rebuild.py > work/crate-map.log
diff research/work-items/RE-002-node115-crate-map-insert/offline.log work/crate-map.log
python3 tools/run_tests.py --only tests/test_crate_map_insert_115.py
python3 -B research/work-items/RE-002-node115-crate-map-insert/register.py
```

rebuild.py builds harness/ twice (`cargo +1.95.0 build --release --offline --locked`,
CARGO_INCREMENTAL=0, temporary target directories), never runs the probe or the node, and checks
records.json and bodies.bin (`--write` refreshes them). bodies.bin is the probe body with its 58
fields zeroed. offline.log is the stdout of the plain run.
