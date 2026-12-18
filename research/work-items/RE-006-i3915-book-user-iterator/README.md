# RE-006 #3915 | How does the book form one user's primary ID iterator?

Orderbook, Linux x86-64 node #115, artifacts/node/115/hl-node
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference c63211e846. All addresses are ELF VAs. Static only.

## Evidence

| Complete FDE, end exclusive | Direct call sites | Set constructor | Selector using same constructor |
|---|---|---|---|
| 0x58ef290..0x58ef4e9 | 0x5acf777 | 0x5346be0 | 0x5913270 |
| 0x58ef4f0..0x58ef749 | 0x55963e6, 0x5599d5f | 0x5346fe0 | 0x59130b0 |

At +0x1a the second argument supplies a word at +0xe8. Negating the
minimum signed word sets overflow and enters the tree path. The root
is at +0xf0 and height at +0xf8. Each node compares 20 bytes starting
at +0x3d0, reads the count at +0x4ae and descends via +0x4b0. Values
start at +8 with stride 88. The other path calls 0x57f7bd0 at +0x106,
rejects failure or index >= length at +0x100, wraps the sum of head and
index once, then uses stride 112 and value offset 24. On a miss the
first output word is 2. Both callers of 0x58ef4f0 test that value.

A hit reads value+64/+72/+80 and builds two cursors, a count and the
pointer book+128 for the call at +0x1d1. Both destinations also receive
the zero-mode path at +0xbd in the
[cancellation selectors](../RE-006-i3915-cancel-selector/README.md).
Each calls [0x5b84420](../RE-006-i3915-slab-id-collection/README.md)
at +0x42. That collector excludes out-of-range indices, tag 2 and rows
with the byte at +192 set. The return stores an iterator at +0, the
book at +72 and the 20-byte key at +80. The caller at 0x5acf777 writes
the following field at +104. A present user with no selected IDs has
word 0, distinct from an absent user and from a nonempty result (1).

## Reconstruction and comparison

state.rs adapts the MIT state, allocator and two-mode selection code
from the selector packet. The probe uses the existing locked manifest
in a temporary directory. The index and returned fields are projections.
The source uses a sorted VecDeque or BTreeMap and a BTreeSet consuming
iterator. Downstream use of the captured book and address remains open.
A single-function probe gave 562 bytes. Separating lookup into its own
module gave 601 with 113 non-field differences, including different
setne registers. Inlining the two-mode selector with false reproduces
both bodies. This establishes a compatible implementation, not the
original Rust declarations or module boundaries.

Two fresh builds agree on code, relocations and unwind inputs. Each
601-byte STT_FUNC has 590 raw equal bytes. The checker places S+A-P,
A=-4, at +0x5d (GOTPCREL to memcmp GLOB_DAT 0x64dfb50), +0x107
(PLT32 to 0x57f7bd0, also called from 0x58f420e), and +0x1d2 (PLT32
to the paired set constructor above). The constructor pairing uses
target call evidence. Swapping them fails. No masks remain after
placement. The 24-byte CIE at 0xca6ed8 and 80-byte FDEs at 0xfb4704
and 0xfb4754 match after resolving the backward CIE and PC-relative
code references. Neither has an LSDA. Each comparison rejects 601
single-byte changes, three wrong destinations, a short extent, missing
field, wrong relocation kind and changed addend.

All equally sized FDEs were searched outside these three fields.
0x23e0a30 and 0x23e0c90 also fit but call 0x24c6ea0 and 0x22bb2f0.
They receive no credit here. See the independent [row consumer
evidence](../RE-006-node115-user-order-rows/README.md). The 455-byte
deque helper matches after five GOT placements and already has coverage.
The local set constructor is 355 bytes against 489. windows.json keeps
its unplaced bytes, fields and target hashes, plus the lookup differences,
caller excerpts and frames. No helper, whole-ELF or acceptance gate claim.
Next compare the sort path in those constructors and trace the use of
the trailing captures through the caller at 0x5acf660.

## Reproduce

Run from the repository root with Python 3.12.3, Capstone 5.0.7,
pyelftools 0.33 and rustc 1.95.0 (LLVM 22.1.2). The verifier invokes
cargo +1.95.0 rustc -j4 --offline --locked --release --lib --target-dir target
-- -Csave-temps -Crelocation-model=pie with RUSTFLAGS=-Cllvm-args=-inline-threshold=225,
ThinLTO, 256 codegen units, opt-level 3 and overflow checks. Only
the synthetic Rust tests execute. They use the platform allocator.

    d=research/work-items/RE-006-i3915-book-user-iterator
    python3 "$d/verify.py" >work/user-iterator.log
    cmp "$d/offline.log" work/user-iterator.log
    rustc +1.95.0 --edition 2021 --test "$d/state.rs" -o work/user-iterator-tests
    work/user-iterator-tests --test-threads=1
    (cd "$d" && sha256sum -c MANIFEST.sha256)
    objdump -d -Mintel --start-address=0x58ef290 --stop-address=0x58ef4e9 artifacts/node/115/hl-node

Use --write to regenerate the two byte files and windows.json, then
--register to run the orderbook shard registrar before make catalogue.
