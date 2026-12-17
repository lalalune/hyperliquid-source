# RE-009 · #11359 · Read scheduled cancels and EVM state from compact ring rows

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Native observations and joins

The [shared span checks](../RE-009-i11359-compact-ring-maps/README.md)
bind both row strides and their value start at 0x18 to native FDEs.
Each map hashes its own ordered 20-byte key stream and length. Empty
descriptors have only child 2. As in the named checkpoint validators,
a duplicate key invalidates a fixture for this projection. Key order
comes from the native buffer traversal and is never sorted.

* [Slot 21](../RE-009-node115-rmp-scheduled-cancel-root/README.md),
  Exchange +0x3fa8, visitor 0x4d9df80. Each 48-byte row starts its
  value with an unsigned count, then has a packed time at row +32.
  The dword zero test at 0x4513377 controls only the time stream.
  Every row still contributes one presence qword to child 1.0.1
  and its own count to 1.1. The tests cover all eight presence
  masks across a wrapped three-row buffer, including no time child.
* [Slot 34](../RE-009-node115-rmp-user-evm-state-root/README.md),
  Exchange +0x3ff8, visitor 0x4d9fda0. The 56-byte row stores
  g, t, T and b at byte offsets 24, 32, 40 and 52. Visitor
  0x3d27bd0 hashes g, t, b and T. The tests materialize the prior
  two-row default/populated control across the wrap, with poisoned
  padding and a skipped physical row. Invalid bool bytes reject
  the affected capture.

Time projection uses the recovered packed-date leaf bytes, including
signed epoch seconds and the original fractional word. Alternative
nonempty map iterators still require separate layout evidence.

## Replay offline

Run at the repository root. The [selected output](offline.log) records the
tested parent, Rust input hashes, validator result and focused tests.

```sh
p=research/work-items/RE-009-i11359-compact-timed-maps
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B research/work-items/RE-009-i11359-compact-ring-maps/check.py
PYTHONPATH=research/work-items/RE-009-node115-rmp-scheduled-cancel-root python3 -B -c 'import verify; verify.native()'
PYTHONPATH=research/work-items/RE-009-node115-rmp-user-evm-state-root python3 -B -c 'import verify; verify.native()'
CARGO_BUILD_JOBS=2 cargo +1.95.0 test --locked --offline --manifest-path src/hl-node/Cargo.toml --test checkpoint_root
```

These are static checks and synthetic materialized images. Local engine
state still supplies no #115 captures. No digest is returned for an
incomplete report, and no live replay or acceptance gate is claimed.
