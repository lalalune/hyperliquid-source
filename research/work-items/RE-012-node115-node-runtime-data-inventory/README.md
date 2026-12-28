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

## #3927 measurement for the 888-function inventory

[The new scan](refresh-3927.log) on `1975fae88d4f` with the
[shared message registration](../RE-012-i3927-shared-message-drop/README.md)
found 955,404 references across 135,440 ranges, including 127 ranges
outside FDEs. Four bytes did not decode. Compared with the
[866-function snapshot](offline.log), 67 objects entered the inventory
and 11 left. All 2,358 common addresses retain their section, kind,
size and number of equal bytes. The sets of users changed, including
23 objects that switched between exclusive and shared.

| Scope | Objects | Bytes | Equal to a build | Open | Open, every user compared | Open, some user uncompared |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| exclusive | 1,882 | 86,248 | 38,072 | 48,176 | 26,060 | 22,116 |
| shared | 543 | 11,699 | 5,151 | 6,548 | 1,868 | 4,680 |

The underlying build comparisons used by this inventory leave 11,408
of 48,616 exclusive jump-table bytes and 10,800 exclusive panic-location
bytes open. These figures reflect the inputs above. Later standalone
data proofs outside those inputs need separate reconciliation.

Of the open exclusive text objects, 404 (6,696 bytes) occur in Rust
sources and 208 (6,726 bytes) do not. Fourteen common objects changed
source-presence flags. For example, the 35 bytes at `0x4337e8` now
occur in `src/hl-node/tests/time_lock_alerter.rs`. The fixture satisfies
the literal search. The object remains open with zero compared bytes.

## Reproduce

    python3 research/work-items/RE-002-node115-data-objects/scan.py 4
    python3 research/work-items/RE-012-node115-node-runtime-data-inventory/data_inventory.py --check

The first line is needed only when `work/` has no refs.pickle. The ownership and comparison columns move as the
registry grows; the address/size/section/kind columns do not.
Test: `tests/test_node_runtime_data_inventory_115.py` (skips the recompute when the cache is absent).
