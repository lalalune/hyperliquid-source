# RE-009 · #11359 · Read the two record types that order books still refused

- Component ID: ABCI / storage (compact root slots 1 and 2)
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit: `619f06ac4e`
- Claim status: observation. Field purposes are not established, so names in
  the Rust code such as `builder` or `history` are labels only.
- Included: the ring form of the account map and every variant of both records.
- Excluded: the B-tree form of either account map, real captures, replay.

The [spot book packet](../RE-009-i11359-compact-spot-books/README.md) left two
nested records unresolved. Any book holding one of them made slot 2
(`spot_books`) unavailable. Slot 1 (`perp_dexs`) calls the same `book_values`,
so it was refused as well. A single missing slot withholds the state root.

## Reproduce

From the repository root, offline. `verify.py` interprets original bytes with
`tools/x86_115.py`; the node is never executed.

```sh
p=research/work-items/RE-009-i11359-compact-book-records
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py" | diff - "$p/offline.log"
cargo +1.95.0 test --locked --offline --manifest-path src/hl-node/Cargo.toml --test checkpoint_book_records
```

## Evidence

Addresses are ELF virtual addresses. Offsets and sizes are bytes. "Unit" is the
extra empty-input leaf at child 1 that `0x4ff2800` creates.

**Book history**, vector at book +128, visitor `0x5aba080`, rows of 272.
`0x59689e0` tests the dword at +0. Value 2 selects child 0, the qword at +8.
Any other value selects child 1, `0x5206e20`. Child 2 holds the tags 0 and 1.

| child | `0x5206e20` input |
| ---: | --- |
| 0, 1 | optional qwords, dword tags at +0 and +0x10 |
| 2 | byte +0x10c |
| 3, 4 | (qword, unit) at +0xe0 and +0xe8 |
| 5 | optional dword, tag +0xd8, value +0xdc |
| 6 | 20 bytes at +0xf8 |
| 7 | optional five-state byte at +0x10d, 5 is absent |
| 8 | the 184-byte order at +0x20 |
| 9 | qword +0xf0 |

**Account orders**, ring map at account value +32, visitor `0x4da1060`, rows of
224 with a qword key at +0 and a 216-byte value at +8. `0x59d7fe0` uses the same
dword test. Value 2 selects `0x5aad4c0` on value +8: the order, then a group of
byte +0xc0, (qword, unit) +0xb8 and a two-state byte +0xc1. Otherwise
`0x59dcd70` reads four children: (qword, unit) at +0xc8 and at +0xd0, each absent
when zero, the order at +0, and `0x5ab10b0` at +0xb8. The last one puts the qword
at +0xc0 in child 0 for tag 0, or with a unit in child 1 for tag 1.

**The shared 184-byte order**, `0x52071c0`.

| child | input |
| ---: | --- |
| 0 | qword +0x98 |
| 1 | optional (qword, unit), dword tag +0 |
| 2 | byte +0xa0 |
| 3 | vector of qwords +0x30, optional qwords +0x10 and +0x20 |
| 4 | eleven-state qword +0x48. State 9 also carries the qword at +0x50 |
| 5 | optional 16 bytes, byte tag +0xa1 |
| 6 | optional record at +0x58, absent when the qword is 2^63: 20 bytes +0x20, qword +0x18, vector of (20 bytes +8, qword +0) rows of 32 |
| 7 | one child, two-state byte +0xb2 |
| 8 | (qword, unit) +0x90 |

Tags are written as little-endian qwords. Each stream concatenates one column
over all rows, and an absent payload creates no child.

## Implementation and comparison

`src/hl-node/src/checkpoint_root/book_records.rs` implements both records.
`spot_books.rs` calls it where it used to return `None`.

`verify.py` runs the complete slot 2 constructor `0x5967d30` and visitor
`0x5967d80` on three synthetic images. Bytes with no assigned meaning are
random. [native.tsv](native.tsv) stores the inputs and the resulting leaf
streams, and the Rust test must produce the same paths and BLAKE3 leaves. The
images cover every variant, books and accounts without records, and records of
only the first or only the second kind.

Controls:

- 22 probes each change one field and must change exactly its leaf. 13 probes
  change bytes listed as unread and must change nothing.
- The Rust test shortens and removes each allocation, and sets ten tags to a
  value outside their type. Each case must leave the slot missing.

Allocation, `memcpy`, vector growth and leaf construction are hooks. The other
90 functions entered are original code. [offline.log](offline.log) lists the
hashes of the 24 bound here.

## Results and limitations

Both former refusals are removed. All inputs are synthetic, so agreement with a
real #115 capture is not shown. How often real books hold these records is
unknown. The Rust reader refuses tags outside the type, where the original
would follow an arbitrary branch. No progress gate is requested.

Next question: the B-tree form of the maps at account value +0 and +32, which
`Reader::records` still refuses.
