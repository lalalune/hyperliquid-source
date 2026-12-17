# RE-009 · #11359 · Decode the alternate ordered-map tree cursors for five compact slots

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Observations

The [ring dispatch checks](../RE-009-i11359-compact-ring-maps/README.md)
bind the alternate branch (descriptor word 0 is 2^63). Its remaining
three words hold a root, height and total length. Five direct calls
reach four distinct iterators. The checker follows each call and
verifies the indexed FDE, member-count path, descent, parent and edge
loads, right child arithmetic and key/value addressing.

| Slots | Iterator | Parent | Edge / length | Key base | Value base, stride | Children |
|---|---|---|---|---|---|---|
| 49 | 0x5133940 | 0 | 0x13c / 0x13e | 0x60 | 8, 8 | 0x140 |
| 19, 21 | 0x5133d90 | 0 | 0x1ec / 0x1ee | 0x110 | 8, 24 | 0x1f0 |
| 34 | 0x51356d0 | 0x160 | 0x244 / 0x246 | 0x168 | 0, 32 | 0x248 |
| 40 | 0x37ca6c0 | 0 | 0xe4 / 0xe6 | 8 | 0xe8, 21 | 0x1d0 |

Offsets are bytes. Keys have stride 20. The value array precedes the
parent in slot 34. In slot 40 the values come after the edge and
length words. There is no uniform tree layout across the four methods.

## Implementation and controls

The reader uses in-order traversal over borrowed fixture node images,
returning references into their distinct key and value columns.
The same per-field visitors now consume value slices from either
storage form. The [time maps](../RE-009-i11359-compact-timed-maps/README.md),
[name and link maps](../RE-009-i11359-compact-names-links/README.md)
and [amount map](../RE-009-i11359-compact-ring-maps/README.md) retain
their raw stream controls.

A synthetic three-node tree for each field must reproduce the full
report of an eleven-row ring with the same ordered entries. The test
also invalidates the last subtree, parent, edge, total, duplicate key,
child ID and height separately. Checking unique IDs, one to eleven
entries per node, counts and consistent ancestry is a conservative
fixture contract. This does not authenticate allocations or prove
all native collection invariants. No new slot numbers are claimed.

## Replay offline

Run at the repository root. The [selected output](offline.log) records the
tested parent, Rust input hashes, validator result and focused tests.

```sh
p=research/work-items/RE-009-i11359-compact-map-trees
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B research/work-items/RE-009-i11359-compact-ring-maps/check.py
python3 -B "$p/check.py"
CARGO_BUILD_JOBS=2 cargo +1.95.0 test --locked --offline --manifest-path src/hl-node/Cargo.toml --test checkpoint_root
```

These are static checks and synthetic materialized images. Local engine
state still supplies no #115 captures. No digest is returned for an
incomplete report, and no live replay or acceptance gate is claimed.
