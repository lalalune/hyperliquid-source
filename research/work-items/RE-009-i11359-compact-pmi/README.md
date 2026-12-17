# RE-009 · #11359 · Decode the compact PMI address branch at slot 54

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [PMI verifier](../RE-009-node115-rmp-pmi-slot-compare/verify.py)
binds compact +0x42b0 to the 21-byte input for ELF VA 0x4d3f050.
At 0x4d3f063 a byte comparison with one precedes the unequal branch
at 0x4d3f066. Only equality advances the pointer by one at 0x4d3f088
and sends the next 20 bytes to child 0. Child 1 hashes the eight-byte
present or absent marker. The named hexadecimal text is never hashed.

[The reader](../../../src/hl-node/src/checkpoint_root/pmi.rs)
distinguishes an absent field from a present all-zero address.
The test moves a high bit through every address byte, perturbs the
final three bytes outside the field, and checks the observed branch
for all 256 byte values. Noncanonical discriminants test the raw
predicate only. This does not claim they arise in valid checkpoints.
The compact report now has 24 available positions.

## Replay offline

Run at the repository root. The [selected output](offline.log) records the
tested parent, Rust input hashes, validator result and focused tests.

```sh
p=research/work-items/RE-009-i11359-compact-pmi
(cd "$p" && sha256sum -c MANIFEST.sha256)
PYTHONPATH=research/work-items/RE-009-node115-rmp-pmi-slot-compare python3 -B -c 'import verify; verify.native()'
CARGO_BUILD_JOBS=2 cargo +1.95.0 test --locked --offline --manifest-path src/hl-node/Cargo.toml --test checkpoint_root
```

These are static checks and synthetic materialized images. Local engine
state still supplies no #115 captures. No digest is returned for an
incomplete report, and no live replay or acceptance gate is claimed.
