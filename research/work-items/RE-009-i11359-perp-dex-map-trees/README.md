# RE-009 · #11359 · B-tree maps in the perpetual DEX checkpoint reader

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `8dbbfa347b205cc12e6c6fde22508721e849b9a7`. Static analysis only.

## Question and result

Can slot 1 read populated maps outside the books when the map header
selects tree storage? The [perpetual DEX reader](../RE-009-i11359-compact-perp-dexs/README.md)
previously required ring buffers here. With the same all-tree image
the reader initially omitted slot 1. After routing six fields through
the existing column reader, all 64 leaf paths and BLAKE3 hashes match
the independent #115 visitor. [Offline checks](offline.log) include
the original refusal and the same test after the change.

## Observations

The [compact index](../RE-009-node115-complete-compact-roots/slots.tsv)
places slot 1 at +0x3ac0. Constructor `0x41f7be0` and visitor
`0x4307630` receive a vector of 512-byte DEX records. In the five
map layouts below, header words are either ring capacity, data, head,
length or `1 << 63`, root, height, length. The tree uses independent
key and value columns. Addresses are ELF VAs. Column notation is
offset/stride in bytes. The two-byte child index precedes the count.

| Map in a DEX | Iterator | Ring stride | Parent | Keys | Values | Count | Edges |
|---|---|---|---|---|---|---|---|
| +312, series | 0x37c4880 | 32 | 0 | 8/8 | 0x60/24 | 0x16a | 0x170 |
| +416 and +448, outer positions | 0x37c3db0 | 56 | 0x160 | 0x168/20 | 0/32 | 0x246 | 0x248 |
| +416 value, inner | 0x37c78d0 | 112 | 0 | 8/8 | 0x60/104 | 0x4da | 0x4e0 |
| +448 value, inner | 0x37c9e40 | 96 | 0 | 8/8 | 0x60/88 | 0x42a | 0x430 |
| +480, descriptions | 0x37c76a0 | 120 | 0x4d0 | 0x4d8/8 | 0/112 | 0x532 | 0x538 |

For example, `0x37c7875` adds 0x4d8 to the key address and
`0x37c787b` multiplies the index by 0x70 for the value. The two
inner maps instead multiply by 0x68 at `0x37c7a99` and 0x58 at
`0x37ca009`. [Native replay](native.log) records every iterator FDE
extent and digest. Names serve as labels for observed fields.

## Reproduction

Run from the repository root. The script reuses the
[offline collector and tree builder](../RE-009-i11359-compact-book-records/verify.py).
It interprets #115 instructions with allocation, copy, vector growth,
leaf creation, append and placeholder-drop hooks. No node or visor
process runs.

```sh
p=research/work-items/RE-009-i11359-perp-dex-map-trees
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/replay.py" | diff -u "$p/native.log" -
objdump -wd --start-address=0x37c76a0 --stop-address=0x37c78c4 artifacts/node/115/hl-node
cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --test checkpoint_perp_dex_maps
```

The fixture places a populated DEX before an empty one. Within each
outer map the inner map counts are 3, 0 and 1. The five bits in the
replay log select tree storage, low bit first in table order. The two
outer position fields switch together. Across all 32 combinations the
interpreter must enter precisely the selected iterators among those
five and emit identical ordered paths and raw streams. The checked-in
TSV contains the all-tree allocations and the all-ring reference streams.

Rust consumes the all-tree image and compares those 64 paths and hashes.
It also rejects a repeated series key, 15 damaged parent/index/count
fields, and each of 26 allocations shortened or removed. These 68
controls check refusal in the reconstructed reader. They do not assert
how the native code treats invalid in-memory structures.

The synthetic nodes exercise height zero and one, with one separator
and one entry per child in the latter case. The fixture tests visit
order without establishing allocator occupancy or balancing rules.
Persisted checkpoint decoding, arbitrary heights, voter data and replay
to a recorded later root remain outside this result. No acceptance gate
changes.
