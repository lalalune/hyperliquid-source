# RE-009 · #11359 · Read the four order book maps when they are stored as B-trees

- Component ID: ABCI / storage (compact root slots 1 and 2)
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit: `208762937e`
- Claim status: observation. Field purposes are not established.
- Included: the tree form of all four maps inside a 288-byte book, in slots 1
  and 2, and native vectors for both nested record types and the account set.
- Excluded: B-trees in the other fields of slot 1, real captures, replay.

The [order record packet](../RE-009-i11359-compact-spot-books-orders/README.md)
reads the 272-byte history rows, the 224-byte account order rows and account
sets of any height. A book whose sides, level pairs, accounts or account orders
were stored as a B-tree was still refused. That made slot 2 (`spot_books`) or
slot 1 (`perp_dexs`) unavailable, and a single missing slot withholds the state
root. This packet was written independently of that one. Its vectors agree with
that reader for both record types and the set, and add the four trees.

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

**Trees.** A map field is a tree when its first qword is 2^63. Root, height and
length follow. The set has the same three words and no ring form.

| map | iterator | parent | keys | values | length | edges |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| sides, book +168 and +200 | `0x5138500` | 0x580 | 0x588, 8 | 0, 128 | 0x5e2 | 0x5e8 |
| level value +80 | `0x513e5d0` | 0xb0 | 0, 16 | 0xb8, 8 | 0x112 | 0x118 |
| accounts, book +232 | `0x5135280` | 0 | 0x3d0, 20 | 8, 88 | 0x4ae | 0x4b0 |
| account value +32 | `0x513dd30` | 0 | 8, 8 | 0x60, 216 | 0x9aa | 0x9b0 |
| set, account value +64 | `0x5330270` | 0 | 8, 8 | none | 0x62 | 0x68 |

Keys and values list offset and stride. The index in the parent is the u16
before the length. Slot 1 has its own instance of each visitor: iterators
`0x37c5dd0`, `0x37c4eb0`, `0x37c8560` and `0x37c8e10` and set `0x45103a0`, below
the book visitor `0x39176d0`. They read the same layouts. The rings at account value +0 and level value +48 have no
tree form.

## Implementation and comparison

The four layouts are rows of `signature_trackers/columns.rs`, whose existing
walker checks parent, index, length and reuse of every node. `maps` in
`spot_books.rs` reads all four, so a repeated key is now refused in each map.
Before, only the account order map had that check.

`verify.py` runs the complete slot 2 constructor `0x5967d30` and visitor
`0x5967d80` on four synthetic images. Bytes with no assigned meaning are
random. [native.tsv](native.tsv) stores the inputs and the resulting leaf
streams, and the Rust test must produce the same paths and BLAKE3 leaves. The
images cover every variant, books and accounts without records, and records of
only the first or only the second kind, and trees of height 0 to 2. It then
runs the slot 1 constructor `0x41f7be0` and visitor `0x4307630` on one DEX that
holds the same books and is otherwise empty. Child 0.0 must equal the whole
slot 2 tree. The Rust test makes the same comparison.

With the reader at `208762937e` the test fails on the `trees` image only.

Controls:

- 22 probes each change one field and must change exactly its leaf. 13 probes
  change bytes listed as unread and must change nothing.
- The Rust test shortens and removes each allocation, sets ten tags to a value
  outside their type, and gives a child node of each tree a wrong parent, index
  and length. Each case must leave the slot missing.

Allocation, `memcpy`, vector growth and leaf construction are hooks. The other
functions entered, 107 in slot 2 and 129 in slot 1, are original code.
[offline.log](offline.log) lists the hashes of the 35 bound here.

## Results and limitations

Books no longer refuse a map stored as a tree. All inputs are synthetic, so agreement with a
real #115 capture is not shown. How often real books hold these records is
unknown. The Rust reader refuses tags outside the type, where the original
would follow an arbitrary branch. No progress gate is requested.

Next question: the maps and sets of slot 1 outside its books, where
`perp_dexs.rs` still refuses a tree.
