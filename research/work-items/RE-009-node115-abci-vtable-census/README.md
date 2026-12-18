# RE-009 #3923: which .data.rel.ro vtables hold abci code, and are their slots compared?

Target: Linux x86-64 hl-node #115, a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Addresses are ELF VAs. The binary is read as data, never run. Registry snapshot: 4c52f0a9b3.

### Method

`census.py` walks .data.rel.ro and keeps every table shaped like a Rust trait vtable: a drop slot that is zero or
a RELATIVE relocation to an FDE start, an unrelocated size, an unrelocated power-of-two alignment (at most 4096, size a
multiple of it), then one or more RELATIVE relocations to FDE starts. A run of method slots ends where the next
table's header starts. The seed set `seeds.txt` is the 2,058 abci first-party window starts in the registry at the
snapshot. A table is kept when its drop or any method is a seed.

### Result (offline.log)

| Item | Count |
| --- | ---: |
| trait-vtable-shaped tables with an abci slot | 1,356 |
| of these, every drop and method slot is a compared window | 1,073 |
| uncompared slot targets in those tables | 164 functions, 72,969 B |

* Observation: every kept table has one or two methods; 714 have a drop function. Across all tables the parser also
  finds tables with 3 to 12 or more methods, so the short abci tables are not an artefact of the run splitting.
* Observation: the components column lists the owners of the compared slots. 556 fully compared tables have only
  abci slots, 419 mix abci methods with rust-core (typically a core drop or shim), the rest add vendored-crates,
  rust-alloc, node-runtime or foundation.
* `targets.tsv` lists the 164 uncompared slot targets, most shared first. They are data-backed leads for the abci
  inventory: each is reached through a table that also holds abci code. It does not make them abci code; 0x14196d0 and
  0x14193f0 (552 B each, in 44 and 23 tables) are shared by many tables and are likely generic.
* Not done: no table's bytes are compared with a build. All slots compared means the code behind the slots matches,
  not that the table layout, size, alignment or order was reproduced. This packet registers no window and changes no gate.

### Reproduce

```
python3 -B research/work-items/RE-009-node115-abci-vtable-census/census.py --check
python3 -B -m unittest tests.test_abci_vtable_census_115
(cd research/work-items/RE-009-node115-abci-vtable-census && sha256sum -c MANIFEST.sha256)
```

`--check` recomputes the ELF-derived columns (va, drop, size, align, methods) from seeds.txt and the binary.
The compared and components columns depend on the registry, so they are a snapshot; rerun without flags to refresh.
