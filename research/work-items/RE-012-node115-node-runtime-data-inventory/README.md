# RE-012 · node-runtime data inventory for node #115 (issue #3927)

- Component: node-runtime. Target: Linux x86-64 `artifacts/node/115/hl-node` #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The captured node is read, never run.
- Status: **observation / measurement**. No window is registered, no gate is changed. This packet measures the
  non-function part of the identity gate (data objects node-runtime code reaches); it does not close it.

## What it does

`data_inventory.py` takes the object partition of `RE-002-node115-data-objects` (every byte of `.rodata`,
`.data.rel.ro`, `.data` assigned to one object, with the bytes a build reproduced), the reference cache of its
`scan.py` (function -> data references, rebuilt by `python3 research/work-items/RE-002-node115-data-objects/scan.py 4`,
about 10 minutes, into the git-ignored `work/`), the live registry and the node-runtime function inventory
(`RE-012-node115-node-runtime-function-inventory/inventory.tsv`, sets A/B/C). It lists every object that at least one
node-runtime function references directly (rip-relative operand or table entry) and says whether only node-runtime
references it (exclusive) or other owners too (shared). Equality comes from RE-002 builds, or from the link-data
fields of `RE-010-i3919-exchange-data-inventory` when one covers the whole object, or from the table check of
`RE-012-node115-node-runtime-jump-tables` (11 jump-table objects, 5,704 B).

`text_in_src` (text objects only) says whether the node bytes of the object occur verbatim in some `src/**/*.rs`.
That is a **source presence** check, not build equality: it says the string is already written down, so a build that
places it is possible, not that one was done.

## Result (at the commit in offline.log)

| Scope | Objects | Bytes | Equal to a build | Open | Open, every user compared | Open, some user uncompared |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| exclusive | 1,817 | 83,808 | 38,105 | 45,703 | 17,200 | 28,503 |
| shared | 552 | 12,133 | 5,095 | 7,038 | 1,195 | 5,843 |

Open exclusive bytes by kind (largest first): text, referenced 12,990; panic location 10,584; jump table 10,076; binary data, referenced 5,958; Rust vtable 3,504; string slices 1,264; constant loaded by code 1,040. Against the 857 inventory open jump tables were 6,368 B: the 12 functions added to the inventory carry their own tables.

Open exclusive text objects: 382 (6,340 B) occur verbatim in `src/`; 207 (6,717 B) do not. This refresh follows the 890-function inventory (17 fewer exclusive objects, 310 B, than the 891 refresh: data used by windows that moved to other components became shared or left).

## Observations, inferences, unknowns

- Observation: jump tables (47,284 B exclusive, 37,208 B equal) and panic locations (10,584 B exclusive, none equal)
  are the largest open kinds besides text.
- Inference: a jump table whose user is a raw-equal window is fixed by that window's layout and the compiled table
  relocations; RE-012-node115-node-runtime-jump-tables does this for the RE-008 decoders and, in
  its window mode, for eleven windows of four other packets. Other node-runtime harnesses need the same object-side read.
- Inference: panic locations need the file &str and line/column from the build; no node-runtime packet records
  `Location` contents yet.
- Unknown: whether the exclusive strings absent from `src/` belong to code not yet written or to wording that
  differs (escapes, or format pieces split differently).

## Reproduce

    python3 research/work-items/RE-002-node115-data-objects/scan.py 4
    python3 research/work-items/RE-012-node115-node-runtime-data-inventory/data_inventory.py --check

The first line is needed only when `work/` has no refs.pickle. The ownership and comparison columns move as the
registry grows; the address/size/section/kind columns do not.
Test: `tests/test_node_runtime_data_inventory_115.py` (skips the recompute when the cache is absent).
