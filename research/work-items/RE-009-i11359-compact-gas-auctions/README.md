# RE-009 · #11359 · Decode three compact gas auction subtrees

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [capture verifier](../RE-009-node115-root-gas-auction-captures/verify.py)
checks 229 spans and binds compact offsets +0x3a00, +0x3a40 and +0x3a80
to slots 28 through 30. They share ELF visitor 0x4d3e9b0. In a fresh
capture the first dword equal to 2 leaves only a zero marker at child 1.
The [nested option](../RE-009-node115-rmp-auction-full-subtrees/verify.py)
at 0x45147f0 tests the same dword for one. In that case the end
quantity at +8 is present, even when its numeric value is zero.

The [six ordered groups](../RE-009-node115-rmp-auction-root-scalars/verify.py)
at 0x3d1ebc0 supply a BucketGuard at +0x10, a start quantity at +0x28,
the optional end quantity, a token at +0x30, the ratio at +0x20 and
the minimum quantity at +0x38. The [Rust implementation](../../../src/hl-node/src/checkpoint_root/auctions.rs)
reuses the earlier two-word guard and two-child quantity visitors.
The prior standalone slots retain their byte boundaries and tests.

All three positions are checked using independent qword vectors, the
empty quantity leaf, outer absence, inner absence, present numeric
zero, dirty tag padding and poisoned inactive payloads. Extra raw
discriminants probe comparison widths only. Nothing here establishes
valid auction transitions or reusing a partially initialized capture.
The compact report now exposes 30 positions.

## Replay offline

Run at the repository root. The [selected output](offline.log) records the
tested parent, Rust input hashes, validator result and focused tests.

```sh
p=research/work-items/RE-009-i11359-compact-gas-auctions
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B research/work-items/RE-009-node115-root-gas-auction-captures/verify.py
for kind in auction-root-scalars auction-full-subtrees; do
    PYTHONPATH="research/work-items/RE-009-node115-rmp-$kind" python3 -B -c 'import verify; verify.native()'
done
CARGO_BUILD_JOBS=2 cargo +1.95.0 test --locked --offline --manifest-path src/hl-node/Cargo.toml --test checkpoint_root
```

These are static checks and synthetic materialized images. Local engine
state still supplies no #115 captures. No digest is returned for an
incomplete report, and no live replay or acceptance gate is claimed.
