# RE-009 · #11359 · Recover the six compact staking children and three nested map levels

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Native observations

The six-list visitor at 0x3713f30 binds slot 9 to Exchange +0x3f08.
Its children visit offsets 0, 88, 32, 96, 80 and 104, in that order.
The singleton value at +32 and the outer map's values both reach
0x3714560. The singleton owns independent destinations.

| Visitor | Native inputs |
|---|---|
| 0x3c53ec0 | 56-byte ring rows, qword key and value at +8 |
| 0x3714560 | Map at +0 followed by a packed clock at +32 |
| 0x3c57710 | 104-byte ring rows with 32-byte keys and value at +32 |
| 0x3716580 | Map at +0 and two 20-byte addresses at +32 and +52 |
| 0x3c53380 | 32-byte ring rows with an Address key and qword at +24 |
| 0x4510ea0 | Set of 32-byte members, separate count at child 1 |

The first two map visitors match the two-span template. The innermost
map uses another register allocation. Its count, dispatch, split and
ordered loop blocks match the corresponding [slot 49 blocks](../RE-009-i11359-compact-ring-maps/README.md)
byte for byte. The descriptor and count bindings are checked separately.

The set's first member is at byte zero. Each node holds up to eleven
members before the parent at +0x160. The parent edge and member count
are 16-bit words at +0x168 and +0x16a. The child array begins at
+0x170. Its traversal retains native in-order membership.

## Checks and limits

Tests use a wrapped outer ring and three map levels, including empty
nested maps, two separate clock destinations, a distinct three-word
permutation and an eleven-member set with a separator. A missing
final byte, malformed edge or excessive height invalidates the
capture. Nonempty map trees are unsupported here. The member tree
and map inputs are borrowed fixture bytes. No staking state transition,
validity, private material or observed chain result is involved.

## Replay offline

Run at the repository root. The [selected output](offline.log) records the
tested parent, Rust input hashes, validator result and focused tests.

```sh
p=research/work-items/RE-009-i11359-compact-staking-root
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/check.py"
CARGO_BUILD_JOBS=2 cargo +1.95.0 test --locked --offline --manifest-path src/hl-node/Cargo.toml --test checkpoint_root
```

These are static checks and synthetic materialized images. Local engine
state still supplies no #115 captures. No digest is returned for an
incomplete report, and no live replay or acceptance gate is claimed.
