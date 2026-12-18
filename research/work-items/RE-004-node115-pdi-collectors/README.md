# RE-004 #3908 · PDI ranges, price collection and stored spot book indices

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Assets, base 09fc348895. Static only. All addresses are ELF VAs.
The question is whether the previously unmatched allocation and failure
paths can come from ordinary Rust vector collection on this toolchain.

## Result

| Target FDE, end exclusive | Source role | Raw equal | RELA |
| --- | --- | ---: | ---: |
| 0x22b3160..0x22b3298 | Range to asset IDs | 276/312 | 9 |
| 0x234b760..0x234b913 | Range to oracle and book prices | 395/435 | 10 |
| 0x236a120..0x236a2d3 | Range to three map lookups | 395/435 | 10 |
| 0x22e4810..0x22e4c7f | Decimal view | 1037/1135 | 25 |
| 0x22e44c0..0x22e4810 | Triple lookup | 839/848 | 3 |
| 0x24c7070..0x24c718c | Deque search | 284/284 | 0 |
| 0x2360700..0x2360833 | Stored spot book indices | 275/307 | 8 |

Two builds agree. Three assets windows add 1,182 compared bytes with
1,066 raw equal and zero differences after placing 29 four-byte operands.
The table also includes the three previously measured helpers and an
orderbook comparison. Those four receive no new window or twin credit.
The search alone is raw-identical. No acceptance gate changes.

[allocator.rs](allocator.rs) forwards allocation and deallocation to the
locked tikv-jemallocator. It makes one guarantee of Rust GlobalAlloc
explicit to LLVM. An allocation result is either null or aligned to
the requested power of two. Both have zero remainder modulo alignment.
The assertion constrains no valid allocation result. The null check and
all failure paths remain. This is a compatible compiler model. Whether
the original code exposed that fact the same way is unknown.

The [prior PDI trial](../RE-004-i3908-a-pdi-collect/) had 43 non-field
differences in 312 bytes. The [price trial](../RE-007-node115-asset-decimals/)
gave a 436-byte collector. In a control build here, cfg plain removes
only the alignment fact. See [offline.log](offline.log) for the measured
extents and [census.json](census.json) for untrimmed control bodies.
The relevant scheduling difference is visible at 0x22b31c5, where the
node restores RSI and RDI before testing the allocation result. The
price collectors restore RSI before the test at +0x5d.

## Range evidence

The inputs to 0x22b3160 are an object pointer and two u64 limits.
The calls at 0x2913ee4 and 0x2be0874 use this entry. For end greater
than start the collector allocates eight bytes per index, up to
2^60−1 elements. Reversed and empty ranges skip the multiply. The
loop forms the checked product of the word at object+80 and 10,000
and adds the index. See the [instruction and range analysis](../RE-004-node115-pdi-range/).
The price collectors use this same arithmetic with 60-byte outputs.
The six overflow references across these three bodies point to
0x64443f0, l1/src/asset/pdi.rs line 32 column 14. The overflow calls
use 0x64df870 and 0x64df520. The cleanup covers the checked arithmetic
in all three bodies and also covers the per-row call in the price cases.

The only full .text matches outside the ten price fields are the two
435-byte FDEs. Their unlinked section bytes coincide. The Rust build
emits distinct symbols at distinct linked addresses with different
PLT32 relocations at offset 0xf8. The caller at 0x2be70b6 reaches
0x234b760, whose call at 0x234b857 selects the 1,135-byte decimal view
at 0x22e4810. The caller at 0x2c51483 reaches 0x236a120, whose call at
0x236a217 selects the 848-byte [three-map view](../RE-004-node115-asset-price-triple/)
at 0x22e44c0. Both linked call paths and all three deque edges are
verified. Swapping either price destination fails. The two source
consumers of the same decimal view yield identical relocation lists
and bytes and are counted once. No 436-byte collector is included.

## Stored-index control

The same allocation model also resolves a 315 versus 307 byte
mismatch in the other branch beside [the token filter](../RE-004-node115-spot-pair-books/).
At 0x2bb3525 a 344-byte token row supplies a pointer and count at
+88 and +96. The input to the call at 0x2bb355a also points to the
vector at +0x3ad8. Each stored index yields a 16-byte descriptor
containing the index and the corresponding 288-byte book's address.
Stored order and repetitions survive. Unsigned index >= length at
0x23607ab goes to the bounds call using 0x6437528, l1/src/books.rs
line 14 column 16. Landing pad 0x2360811 frees the full allocation
before resume. The orderbook attribution follows [the location evidence](../RE-001-node115-loc-edge-23607f0/).

[stored.py](stored.py) uses the repository's static x86 model on the
target and both Rust variants. The calls are hooks for allocation,
exceptions, free and resume. All 3,124 combinations of lengths 0..3
and lists of up to four indices from 0, 1, 2, 3 and u64::MAX agree.
Six additional controls check allocation failure and size boundaries.
92/95 target instructions are reached. The two aligned allocation
instructions require a nonzero request below eight despite a 16-byte
stride. UD2 follows a nonreturning bounds call. Separate mutations of
allocation size, bounds condition, book stride, descriptor offset,
error alignment and cleanup size all fail. [stored.json](stored.json)
retains the rejected traces and the complete 315-byte control.

## Reproduce

Run from the repository root on Linux x86-64. The Rust inputs are
MIT repository sources. [replay.sh](replay.sh) copies the existing
[decimal harness](../RE-007-node115-asset-decimals/harness/) under work,
adjusts its relative error-crate path, and uses its actual Cargo.lock.
It includes the unchanged [range implementation](../../../src/node115-assets/src/pdi_collect.rs),
the triple probe with [collect.rs](collect.rs), and [allocator.rs](allocator.rs).
The six range tests use a local import and explicit empty u64 arrays
to avoid ambiguous serde_json comparisons. Cargo can warn about the
custom plain cfg and unused fields of the projection. The stored-book
probe links the same locked allocator. Only synthetic Rust tests run.

```sh
p=research/work-items/RE-004-node115-pdi-collectors
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-007-node115-asset-decimals/harness/Cargo.toml
bash "$p/replay.sh" >work/pdi-replay.log
diff -u "$p/offline.log" work/pdi-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x22b3160 --stop-address=0x22b3298 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x234b760 --stop-address=0x234b913 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x236a120 --stop-address=0x236a2d3 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x2360700 --stop-address=0x2360833 artifacts/node/115/hl-node
make verify catalogue-check
```

The builds use rustc 1.95.0, LLVM 22.1.2, ThinLTO, opt-level 3,
overflow checks, 16 codegen units for prices and four for stored
indices. See offline.log for parser versions, hashes, 14 harness tests
and two stored-index tests. To register from a clean base use the
existing assets driver, then regenerate the catalogue.

```sh
python3 -B -c 'import runpy,sys; sys.path.insert(0,sys.argv[1]); import census; runpy.run_path(str(census.DRIVER))' "$p"
make catalogue
```

## Comparison scope and limits

[bodies.bin](bodies.bin) stores complete unlinked symbols in table
order through the deque search. [books.bin](books.bin) is the last
row. Masks are compiler RELA PC32, PLT32 and GOTPCREL fields. The
collector addends are all -4. [census.py](census.py) checks the
operands, applies S+A-P and verifies the entire result. Each wrong
destination, shifted target and one-bit change at each placed byte
fails. The decimal view reuses the earlier operand map, checks the
underlying SIMD constants and power table and accounts for the second
constant's offset within its pool. Capstone reports a two-byte
displacement size on the prefixed subpd. Its decoded RIP operand
starts four bytes before instruction end and agrees with the actual
four-byte RELA field and the target address.

CFI agrees after excluding trailing zero padding. The LSDA call sites
and headers agree. Full unwind placement, personality, source Location
identity, helper closure and integrated linkage remain open. The
decimal harness retains a stand-in for Book::price at 0x38d26a0.
No virtual dispatch was needed for these collectors. Next follow
the two distinct uses at 0x2be0874 and 0x2be70b6 in the same caller
0x2bdf8f0 to determine how those results are combined.
