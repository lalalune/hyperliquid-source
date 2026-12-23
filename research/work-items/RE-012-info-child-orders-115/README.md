# RE-012 #3921 · How does openOrders resolve child IDs?

Component orderbook since 2026-12-19, first registered as info-api. These functions are shared order-book code that the openOrders
collectors call; see ../RE-015-node115-info-api-order-render-owners/. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF VAs, exclusive ends. Source base 9799616e0d, checked on
aa193c41c4. Partial identity evidence only. No gate change.

## Evidence

The [market projection](../RE-012-info-order-markets-115/) reaches
0x2367170 for perpetual orders and 0x2362850 for spot. Both have
paths that render children recursively. The following calls connect the
market row builders to the four measured functions.

| Market | Slab builder and call | Secondary builder and call | Child collector | Callback sites and destination |
|---|---|---|---|---|
| Perpetual | 0x23db9b0 at 0x23dbc53 | 0x23de9f0 at 0x23ded4f | 0x234e5f0 | 0x234e646 and 0x234e6f8 → 0x2427800 |
| Spot | 0x23dbe90 at 0x23dc1ff | 0x23de360 at 0x23de78f | 0x236a2e0 | 0x236a336 and 0x236a3e8 → 0x2427470 |

At 0x23dbc11 the slab builder reads the start and count at +0x58
and +0x60, constructs the end at start + 8 times count, and supplies
book, user and metadata pointers. At 0x23dbcec it stores the child
vector at result +0x30. The spot builder has the corresponding store
at 0x23dc2b7. Each collector advances the cursor by eight before
the callback. The high-bit-only first word skips the ID, including
before the first allocation. Empty or entirely skipped input returns
(0, 8, 0). The first hit allocates 672 bytes for four 168-byte rows.
Subsequent hits retain input order and duplicates. A fifth hit
requests one more row via 0x231e050 with alignment 8 and stride 168.

The callback searches the 20-byte address map at book +0xe8 and
then the ID map at user value +32. Each supports a tree or a
sorted deque. The deque searches call 0x24c6ea0 and 0x24c68e0.
Compact strides are 112 and 224, with values at +24 and +8.
Either miss takes the fallback. A secondary hit takes precedence
over a slab hit. Perpetual compares the low dword with two at
0x2427b1d. Equality passes payload +8 to 0x23de9f0, otherwise
0x23ddd90 receives the word at book +0x110 and the whole payload.
Spot calls 0x23e02c0 at 0x2427795, which calls 0x23de360 for tag two.

On fallback, zero entries skip, one compares the ID at entry +8
directly, and larger maps use wrapping multiplication by
0xf1357aea2e62a9c5 followed by rotation left 20 and call 0x26f5c10.
This inlined split distinguishes the API callbacks from the order
removal probes. A returned index at or above the count reaches
the bounds panic with indexmap/src/map.rs 762:26. A slab index at
or above the slab length instead skips the ID. The fallback reads
entry +16, uses a 272-byte slot, skips slot tag two, and has no
second user check. The slab calls at 0x2427b93 and 0x24277c3
reenter the respective builders. Both builders write a trailing
word at +0xa8 (0x23dbdc5 and 0x23dc38d). Only 168 bytes are
copied into the child row. The word's meaning remains unknown.

## Implementation and comparison

[build.sh](build.sh) adapts the existing MIT [perpetual](../RE-006-i3915-perp-children/)
and [spot](../RE-006-i3915-children/) probes in fresh work directories.
It uses their locked dependencies, allocator contracts and marker
tests, calling FastMap::get directly in each closure. The names
and unused fields are inferred. The external rendering contracts
remain unresolved. The inherited spot book models only the prefix
accessed here. The two release settings recover separate functions.

| FDE extent | Role | Raw equal | RELAs | Placed | Candidates before placement |
|---|---|---:|---:|---:|---:|
| 0x2427800..0x2427bbb | Perpetual callback | 918/955 | 10 | 955 | 1/45 |
| 0x2427470..0x24277f1 | Spot callback | 864/897 | 9 | 897 | 1/21 |
| 0x234e5f0..0x234e7fb | Perpetual Vec | 473/523 | 13 | 523 | 2/27 |
| 0x236a2e0..0x236a4eb | Spot Vec | 474/523 | 13 | 523 | 2/27 |

The callbacks implement first-party query logic in FnMut shims.
The two rust-alloc collectors share offset zero of [bodies.bin](bodies.bin).
Three distinct raw objects total 2,375 bytes. Four distinct linked
functions total 2,898 bytes, 2,729 equal before placement. None is
raw equal. Only four-byte PC32, PLT32 and GOTPCREL operands are
masked during candidate selection across single-start FDEs of the
same length. [census.py](census.py) checks each operand against
decoded target instructions, applies S−4−P and compares all bytes.
Only the intended VA matches each assignment. All 2,718 mutations
outside the fields, 45 destination shifts and four individual
callback swaps fail. Symbol hashes and ThinLTO suffixes are omitted
from display names only. [census.json](census.json) preserves the
unplaced code, destinations, source hashes and unwind records.

The callbacks share CIE 0xca6ed8 and have 80-byte FDEs without
LSDA. The collectors use CIE 0x103d604, 84-byte FDEs and 56-byte
LSDAs at 0x211964 and 0x2132e8. Each has eight sites. An unwind
from the later callback lands at +0x1f2 to release the vector.
Reserve lands at +0x1cb to release the pending row first. The
initial allocation error path lands at +0x1e0 to drop the first
row. All four full frames match after placing references. No
vtable dispatch was seen. Dynamic slots, the resume stub and
five panic path, line and column triples are checked.

With 256 codegen units and inline threshold 225 both callbacks
place, but collection is 725 bytes. Six existing helpers also
place in this build, with no added credit. These are the deque
searches, index probe, row and vector drops and reserve. The index
probe has four extra object CFI padding bytes. The reserve callee
at 0x231dc90 is 233 bytes versus 380 here. Three units and threshold
80 yield 507-byte collectors. Adding a second reserve user with
variable count and byte alignment restores all three reserve
arguments and yields 523 bytes. In this setting the callbacks are
1,509 and 1,449 bytes, reserve is 127 and the drops are 125 and 98.
The second user is a build control. These settings do not establish
the original partitions or a single matching link.

## Reproduce

Use the repository root on Linux x86-64, the pinned Rust toolchain,
Capstone, pyelftools and the authenticated FDE index. [offline.log](offline.log)
records two fresh builds. Each runs five tests per market including
layout, both map forms, misses, duplicates, precedence, invalid slab
indices, tag two and growth. These tests exercise the projections
with marker builders. No captured code runs.

```sh
set -eu
p=research/work-items/RE-012-info-child-orders-115
(cd "$p" && sha256sum -c MANIFEST.sha256)
make fde-index
for d in work/i88/A work/i88/B; do
    bash "$p/build.sh" "$d"
    python3 -B "$p/census.py" "$d"
done
```

The rendering functions, top-level market collectors and component
identity remain open as a group. Next compare the spot tag-two
builder at 0x23de360 with the linked slab rendering path.
