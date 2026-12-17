# RE-009 · #11359 · Project compact EVM remaining amounts in ring order

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Observation

The #115 slot 49 raw visitor at `0x4da2e60` takes compact Exchange
`+0x4138`. The original [named and raw visitor proof](../RE-009-node115-rmp-evm-remaining-root/README.md)
binds the key, quantity and length visitors. The additional checker
pins the collection dispatch and row loop within each indexed FDE.
The same two-span shape also appears in four sibling map visitors.
Their value layouts require their own evidence.

At `0x4da2e71`, length comes from descriptor qword 3. At
`0x4da2eb2` and `0x4da2f14`, qword 0 selects the alternate iterator
when it equals 2^63. Otherwise the nonempty path subtracts capacity
from head (qword 2) once when needed. It splits at the number of
remaining rows before the buffer end. At `0x4da2fb1`, offsets are
scaled by 32 and added to the base in qword 1. At `0x4da3042` the
first span precedes the second, with each key at +0 and amount at +24.

## Reconstruction and limits

`from_compact_exchange_with_allocations` accepts borrowed slices keyed
by opaque words. It uses the existing Rust `ring_slices` primitive
with a zero base after checking arithmetic and complete capacity.
The raw key and quantity columns hash exactly the visited bytes. Each
nonempty map has one no-write quantity sibling, independent of row
count. Empty descriptors produce only child 2, the zero count.

The test matrix covers all 50 combinations of lengths 1–5 and heads
0–9 for capacity 5, including equality and both wraps. It also checks
every truncated prefix of a two-row buffer. Unsupported nonempty tree
maps, absent buffers and invalid bounds stay missing. Neither the
ring allocation nor a checkpoint file is reconstructed from local
engine state.

## Replay offline

Run at the repository root. The [selected output](offline.log) records the
tested parent, Rust input hashes, validator result and focused tests.

```sh
p=research/work-items/RE-009-i11359-compact-ring-maps
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B research/work-items/RE-009-i11359-compact-ring-maps/check.py
PYTHONPATH=research/work-items/RE-009-node115-rmp-evm-remaining-root python3 -B -c 'import verify; verify.native()'
CARGO_BUILD_JOBS=2 cargo +1.95.0 test --locked --offline --manifest-path src/hl-node/Cargo.toml --test checkpoint_root
```

These are static checks and synthetic materialized images. Local engine
state still supplies no #115 captures. No digest is returned for an
incomplete report, and no live replay or acceptance gate is claimed.
