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
fields of `RE-010-i3919-exchange-data-inventory` when one covers the whole object.

`text_in_src` (text objects only) says whether the node bytes of the object occur verbatim in some `src/**/*.rs`.
That is a **source presence** check, not build equality: it says the string is already written down, so a build that
places it is possible, not that one was done.

## Result (at the commit in offline.log)

| Scope | Objects | Bytes | Equal to a build | Open | Open, every user compared | Open, some user uncompared |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| exclusive | 1,762 | 79,323 | 31,429 | 47,894 | 17,575 | 30,319 |
| shared | 525 | 11,822 | 4,946 | 6,876 | 894 | 5,982 |

Open exclusive bytes by kind (largest first): jump table 13,060; text, referenced 12,586; panic location 10,776; binary data, referenced 5,565; Rust vtable 3,536; constant loaded by code 980.

Open exclusive text objects: 342 (5,987 B) occur verbatim in `src/`; 205 (6,666 B) do not.

## Observations, inferences, unknowns

- Observation: jump tables (43,592 B exclusive, 30,532 B equal) and panic locations (10,776 B exclusive, none equal)
  are the largest open kinds besides text. Six 900 B jump tables (0x45e084, 0x45e450, 0x45fad0, 0x45fe9c, 0x80d3d8,
  0x80d7a4) have only compared users.
- Inference: a jump table whose single user is a raw-equal window is fixed by that window's layout; comparing it needs
  the compiled object's table relocations (the RE-010 link_data.py method), which node-runtime harnesses do not keep yet.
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
