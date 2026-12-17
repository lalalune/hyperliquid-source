# RE-009 · #11359 · Bind the compact initial USDC EVM balance to slot 47

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [three quantity checks](../RE-009-node115-rmp-exchange-quantity-subtrees/verify.py)
pin the field at compact +0x4268 and the visitor at ELF VA 0x43c6a50.
The first child reads an eight-byte word. The other descriptor at
0x6487b30 reaches a zero-width visitor. The allocator at 0x141a020
starts the count at zero. The finalizer at 0x141a2bf skips the
byte update for zero count. The result is still a leaf.

[The reader](../../../src/hl-node/src/checkpoint_root/initial_balance.rs)
keeps both children even for a zero balance. The test checks four values
against retained independent word digests, including a non-palindromic
value and the largest unsigned word. Child 1 is checked against the
BLAKE3 empty-input vector and explicitly distinguished from eight zero
bytes. Mutating both neighbor words leaves this branch unchanged.
The compact report now has 23 available positions. This adds no bridge
balance accounting, amount conversion or source for the actual balance.

## Replay offline

Run at the repository root. The [selected output](offline.log) records the
tested parent, Rust input hashes, validator result and focused tests.

```sh
p=research/work-items/RE-009-i11359-compact-initial-balance
(cd "$p" && sha256sum -c MANIFEST.sha256)
PYTHONPATH=research/work-items/RE-009-node115-rmp-exchange-quantity-subtrees python3 -B -c 'import verify; verify.native()'
CARGO_BUILD_JOBS=2 cargo +1.95.0 test --locked --offline --manifest-path src/hl-node/Cargo.toml --test checkpoint_root
```

These are static checks and synthetic materialized images. Local engine
state still supplies no #115 captures. No digest is returned for an
incomplete report, and no live replay or acceptance gate is claimed.
