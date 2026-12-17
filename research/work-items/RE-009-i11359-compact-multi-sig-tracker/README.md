# RE-009 · #11359 · Join compact multisignature map records to nested Address sets

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The slot 35 visitor 0x3d2a5f0 binds Exchange +0x4018. It checks a
one-child destination and tail-jumps to 0x3c605b0 with unchanged
input. The embedded three-child map shares the two-span template
for a 56-byte row, key at +0, value at +24. Its alternate iterator
0x37c3db0 has the same normal cursor instructions as the
[slot 34 cursor](../RE-009-i11359-compact-map-trees/README.md).
The comparison normalizes branch addresses to relative offsets
and leaves the out-of-line error handling unclaimed.

## Values

0x3d2a530 passes the 24-byte set at value +0 to 0x4511e20 and the
word at +24 to the u64 writer. The set loads root, height and count
from +0, +8 and +16. Its nodes have the same key, edge, count and
child offsets as the [two other Address sets](../RE-009-i11359-compact-address-sets/README.md).
A set of zero members contributes its count without initializing a
member stream. The complete paths beneath slot 35 are:

| Path | Input |
|---|---|
| 0.0 | Outer 20-byte keys |
| 0.1.0.0 | All member addresses in outer row and inner tree order |
| 0.1.0.1 | One qword count per set |
| 0.1.1 | One trailing qword per value |
| 0.2 | Map count |

The test compares a wrapped outer ring to a tree with the same
ordered keys. It checks mixed and empty sets, address reuse across
different sets, missing members and alias rejection. The accepted
fixture subset excludes overlapping inner tree allocations. No
authorization or signature logic is inferred.

## Replay offline

Run at the repository root. The [selected output](offline.log) records the
tested parent, Rust input hashes, validator result and focused tests.

```sh
p=research/work-items/RE-009-i11359-compact-multi-sig-tracker
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B research/work-items/RE-009-i11359-compact-map-trees/check.py
python3 -B research/work-items/RE-009-i11359-compact-address-sets/check.py
python3 -B "$p/check.py"
CARGO_BUILD_JOBS=2 cargo +1.95.0 test --locked --offline --manifest-path src/hl-node/Cargo.toml --test checkpoint_root
```

These are static checks and synthetic materialized images. Local engine
state still supplies no #115 captures. No digest is returned for an
incomplete report, and no live replay or acceptance gate is claimed.
