# RE-001 #3906 · How do the map readers compact 48-byte input rows?

Foundation allocation, rust-alloc dependency. Linux x86-64 node #115
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 44a95d9844. Static comparison of three open caller leads in
[the owned inventory](../RE-001-node115-foundation-owned-inventory/callers.tsv).

## Evidence

ELF VAs and exclusive ends from .eh_frame. The full caller FDEs decode
with one call each to the respective collector.

| Caller | Call site | Collector | Raw | Outside fields |
|---|---|---|---:|---:|
| 0x422d420 | 0x422d5b6 | 0x3d5ca30..0x3d5cbfd | 441/461 | 441/441 |
| 0x422c960 | 0x422cb1a | 0x3d5d140..0x3d5d31d | 457/477 | 457/457 |
| 0x422d420 | 0x422d606 | 0x3d72660..0x3d7298c | 785/812 | 784/784 |

At 0x422d58a and 0x422cae7 the callers multiply the count by
three then shift by four before adding the base pointer. They store
the base twice, capacity and end. The callee uses end minus current
divided by 48. An empty range skips copying. The main loop moves four
rows per pass. It advances the input 192 bytes and the destination
128 bytes. The tail handles zero through three remaining rows.
Each output takes 20 bytes at +0 and eight bytes at +24. At 0x3d5cab0
the latter load uses r9. At 0x3d5d1c0 it uses movsd through xmm0.

At 0x3d5cb76 the code tests bit 4 of the allocation size. Even input
capacities reuse the allocation directly. For odd capacities it rounds
the allocation down to a multiple of 32 and requests a resize. The
output capacity is floor(48 * input capacity / 32). The null return
path calls the allocation error handler. Cleanup tests the original
capacity, releases the original extent when nonzero and resumes unwind.
The floating-point instance has the same tail 16 bytes later relative
to its own start. The code also contains a zero rounded-size branch,
unreachable for a valid odd capacity.

### The downstream membership test

After the first projection, 0x422d5bb..0x422d606 loads the output
pointer and count, computes the end with a five-bit shift and passes
both pointers and a tree reference to 0x3d72660. The first lookup
reads the node length at +0xe6, compares 20 bytes through 0x64dfb50
at 0x3d726f1 and follows the child at +0xe8 plus eight times the
index. Misses skip a 32-byte row. The first hit at 0x3d72776 loads
the payload at +24 and requests 32 bytes. Later hits append eight bytes,
calling 0x43bd910 for growth when full. At 0x422d613 the caller tests
the resulting count against a threshold. This explains the two adjacent
collectors as projection followed by key selection.

The Rust filter followed by map gives the matching SpecFromIterNested
instance. Replacing both adapters with filter_map gives 940 bytes.
Tests include an empty tree, multiple levels, duplicate hits, growth
and input order. A BTreeSet of 20-byte keys explains the layout.
A map of the same keys to unit would also fit.

## Implementation and comparison

[rows.rs](rows.rs) maps an owned Vec iterator to key and payload pairs.
The input tail is opaque. The temporary wrapper relocations select both
alloc::vec::in_place_collect::from_iter_in_place symbols by name. The
compiled integer and floating representatives explain the instruction
classes. They cannot identify the business types, signedness, use of
padding or original source annotations. The non-Copy variant produces
229 and 239 bytes. With Copy, two clean rustc builds agree on the full
STT_FUNC bodies and metadata.

Three FDEs, zero raw-equal, three relocation-qualified, zero unmatched.
1,683/1,750 bytes raw and 1,682/1,682 outside 17 four-byte fields. Each body
has one match across all equal-size FDEs. At distances 107, 88, 72
and 12 from each projection end, GOTPCREL binds realloc, allocation
error and two sdallocx references. At distance 4 PLT32 binds
_Unwind_Resume. In the selection body
GOTPCREL at +147 and +515 names memcmp, +301 malloc, +770 the raw
vector error handler and +800 sdallocx. PLT32 at +700 names reserve
and +808 resume. All addends are -4. [census.json](census.json) includes
the unplaced operands, raw target bytes, differences, call sites,
controls, .rela.dyn slot values and unwind records. [bodies.bin](bodies.bin)
contains the three unplaced functions in table order.

Applying the observed bindings reproduces the code. The comparator
checks the relative slots, PLT import, personality and every placed
CIE (32 bytes), FDE (80 or 84) and LSDA (16). The projection LSDA covers the error
path with a 14-byte range starting 98 bytes before the end and a
landing pad 30 bytes before the end. The selection LSDA maps +675..+704 to +774. Truncation, extension, shifting
one byte, flipping a bit at every position and corrupting relocation
kind, addend or symbol all fail. Four Rust tests cover strides, empty
and partially consumed iterators, allocation parity, loop boundaries
and floating-point bits including negative zero and NaNs.

## Reproduce

Linux x86-64, Python 3.12.3, pyelftools 0.33, Capstone 5.0.7 and
rustc 1.95.0. From the repository root run

    p=research/work-items/RE-001-node115-compact-map-rows
    (cd "$p" && sha256sum -c MANIFEST.sha256)
    python3 -Bu "$p/census.py"
    python3 -B "$p/register.py"
    python3 tools/byte_window_overlaps.py
    make verify catalogue-check

[offline.log](offline.log) records tool versions and input hashes.
The probe uses rustc directly with edition 2024, x86_64-unknown-linux-gnu,
opt-level 3, overflow checks, ThinLTO, 16 codegen units and saved
objects. Linking is suppressed. Only independent tests using the
system allocator execute. The allocator interface in jem.rs adapts
RE-001-node115-oracle-row-cleanup with a resize operation. Initial
generation used census.py --save, register.py --write and make catalogue.

## Limits

The allocator slots resolve to 0x635a7a0 and 0x635de30, already covered
by RE-002-node115-jemalloc-source-link. No extra coverage is claimed
for those, the imported memcmp or the growth routine. The dynamic
error path, complete caller algorithms,
other data and combined link remain open here. No vtable access appears
in the two collectors. No gate changes. Next identify the operation
after 0x422cb1a through slot 0x64ea688 (0x41f9720) and test its use of the projected
payloads.

## Registration on main (2026-12-22)

0x3d5ca30 and 0x3d5d140 are already registered on main as
`node115-p01-address-in-place-collect-*`, so register.py adds only 0x3d72660. The comparison of
all three functions is unchanged.
