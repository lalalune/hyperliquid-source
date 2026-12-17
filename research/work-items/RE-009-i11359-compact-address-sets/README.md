# RE-009 · #11359 · Read compact address sets from borrowed tree images

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Slots 7 and 44 are `allowed_liquidators` at +0x41e8 and
`disabled_precompiles` at +0x4250. Both use 24-byte descriptors.
[The prior check](../RE-009-node115-rmp-exchange-address-sets/verify.py)
joins their checkpoint writers to the member and count appenders.
[The new check](check.py) authenticates the ELF, selects each indexed
FDE and checks 13 additional instruction spans in each body.

## Native positions and traversal

In ELF VA order for slot 7, 0x5330fab loads count at +16, 0x5331020
loads root at +0, and 0x5331043 loads height at +8. Zero count skips
member traversal via 0x53312a1 and sends the count to 0x53312bd.
The corresponding slot 44 instructions are 0x470 bytes earlier.
Each set has its own 20-byte appender binding.

Node keys start at +8 with 20-byte stride. Length is the u16 at +0xe6.
The first descent follows +0xe8. Ascending reads the parent at +0
and its edge at +0xe4. The next descent at 0x53311be uses +0xf0
plus eight times the separator index. These paths visit the left
subtree, separator and right subtree in that order. Slot 7 spans
0x5330f90..0x53313f5 and slot 44 spans 0x5330b20..0x5330f85.

## Bounds and gaps

[The Rust reader](../../../src/hl-node/src/checkpoint_root/address_sets.rs)
hashes visited addresses into one leaf and the original count into
another. Zero count yields child 1 only. Nonempty sets require
`from_compact_exchange_with_address_nodes` and a caller-provided map
of fixture IDs to borrowed node bytes. No pointer is dereferenced.
The ordinary compact report has 30 guaranteed rows, up to 32 for
the two evidenced empty sets. Nonempty unresolved inputs stay missing.

Tests check two-level traversal with both sets, count-only emptiness,
missing and truncated nodes, cycles, duplicate keys, wrong parent
or edge, impossible heights and count discrepancies. A failed walk
publishes no partial digest. One set remains independent of the other.
A positive node length bounded by 11, unique members, unique nodes,
matching backlinks and an upper bound on height are defensive input
checks. The height bound follows from at least two children per internal
node. This does not recover malformed-pointer behavior or prove
insertion occupancy or key-order invariants. The caller still has
to supply a valid tree at the selected height.

## Replay offline

Run at the repository root. The [selected output](offline.log) records the
tested parent, Rust input hashes, validator result and focused tests.

```sh
p=research/work-items/RE-009-i11359-compact-address-sets
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/check.py"
PYTHONPATH=research/work-items/RE-009-node115-rmp-exchange-address-sets python3 -B -c 'import verify; verify.native()'
CARGO_BUILD_JOBS=2 cargo +1.95.0 test --locked --offline --manifest-path src/hl-node/Cargo.toml --test checkpoint_root
```

These are static checks and synthetic materialized images. Local engine
state still supplies no #115 captures. No digest is returned for an
incomplete report, and no live replay or acceptance gate is claimed.
