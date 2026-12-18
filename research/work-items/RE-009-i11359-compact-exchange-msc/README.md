# RE-009 · #11359 · Decode twelve Exchange MSC children including the three-vector array

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

This is the final Exchange slot 58 (+0x3908). The inner Locus field
with the same name is outside this change. Visitor 0x3d25f00 checks
for twelve destinations and stages these offsets in order.

| index | byte offset | visitor observation |
| ---: | ---: | --- |
| 0 | 96 | address map, 40-byte rows, qword +24 then nested tag +32 |
| 1 | 16 | three vectors of 16-byte pairs, then a nested tag |
| 2 | 0 | dword-tagged optional double at +8 |
| 3 | 176 | two qwords, +8 before +0 |
| 4,5 | 244,245 | two separate raw bytes |
| 6 | 160 | qword and raw byte, absent when the byte is 2 |
| 7 | 200 | qword |
| 8 | 232 | resident 12-byte time |
| 9 | 208 | address set with parent at +0 and members at +8 |
| 10 | 128 | address map, 56-byte rows, optional address +32 then time +20 |
| 11 | 192 | qword |

At 0x3d3eb80, all three vectors share a child and the other child gets
a literal qword three. Vector lengths still visit their own stream. The
pairs are a qword and a (qword, unit) value. The two enum visitors
0x472e2d0 and 0x364c940 stage a nested zero or one qword. Neither is a
raw byte. Only binary tags are admitted for these typed inputs.

The reader supports the ring arm of both maps. Nonempty tree-backed
maps, invalid tags and missing backing bytes keep the entire slot
unavailable. The set uses the address tree traversal. The mixed test
covers both map strides, one wrapped queue, both address option tags,
a two-member set, a skipped middle vector, all five short allocations,
the byte-2 absence case, negative zero and malformed discriminants.

## Replay offline

Run at the repository root. The [selected output](offline.log) records the
tested parent, Rust input hashes, validator result and focused tests.

```sh
p=research/work-items/RE-009-i11359-compact-exchange-msc
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/check.py"
CARGO_BUILD_JOBS=2 cargo +1.95.0 test --locked --offline --manifest-path src/hl-node/Cargo.toml --test checkpoint_root
```

These are static checks and synthetic materialized images. Local engine
state still supplies no #115 captures. No digest is returned for an
incomplete report, and no live replay or acceptance gate is claimed.
