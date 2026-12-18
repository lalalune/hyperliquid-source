# RE-009 · #11359 · Recover the compact spot TWAP queue and both nested tracker maps

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Observations

Slot 18 at +0x3ce8 reaches the three-group visitor 0x5ab1260.
The static checker binds the queue and both outer and inner maps
to their visitors, including the two different inner strides. It
checks descriptor sizes and relocation slots separately from field
arithmetic, child counts and no-write visitors. Offsets are bytes.

| Visitor | Input | Visited offsets in child order |
| --- | --- | --- |
| 0x5ab1260 | Tracker | 0, 24, 56 |
| 0x5331460 | 40-byte queue item | 8 (clock), 20 (Address), 0 (word) |
| 0x5ab0ef0 | First map's 104-byte inner value | 84, 0, 40, 72, 48, 56, 64 |
| 0x5ab1450 | Second map's 88-byte inner value | 64, 0, 16, 56 |
| 0x5ab17d0 | Shared 40-byte value | 32, 33, 0, 34, 8, 16, 24 |
| 0x5ab1340 | Second map's 16-byte pair | 8 (byte), 0 (quantity) |

The outer rings have 56-byte rows. Each Address precedes a map
descriptor at +24. Inner keys take eight bytes. Each owner appends
a count to its map's count stream, including zero for an empty
map. The shared 40-byte visitor sends two individual bytes before
the first word. Its third byte (offset 34) selects a qword in
a single-child branch. At +24, a zero word suppresses the
quantity payload while the marker stream still receives LE64(0).
The quantity siblings reach two distinct no-write visitors.

## Controls and limitations

The test checks both complete nested branches, including a wrapped
outer ring, an empty owner between populated owners, two side
discriminants and mixed quantity presence. Missing final inner bytes
and a malformed side byte reject the enclosing slot. Nonempty trees
and shared backing allocations are outside this projection. The
names of individual field words are not established. Byte-order
tests on synthetic inputs do not establish matching tracker updates.

## Replay offline

Run at the repository root. The [selected output](offline.log) records the
tested parent, Rust input hashes, validator result and focused tests.

```sh
p=research/work-items/RE-009-i11359-compact-spot-twap-tracker
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/check.py"
CARGO_BUILD_JOBS=2 cargo +1.95.0 test --locked --offline --manifest-path src/hl-node/Cargo.toml --test checkpoint_root
```

These are static checks and synthetic materialized images. Local engine
state still supplies no #115 captures. No digest is returned for an
incomplete report, and no live replay or acceptance gate is claimed.
