# RE-010 #3919 | What rows do the two state scans turn into a map?

Exchange orchestration. Linux x86-64 node #115, artifacts/node/115/hl-node,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
References 38d9142afe and 7cc35235ab. ELF virtual addresses and exclusive ends. MIT static
probe adapted from [the string-key builder](../RE-010-i3919-exchange-l1map-from-string-rows/README.md).
No execution of captured or rebuilt binaries. No gate change.

## Evidence

The [two exchange state readers](../RE-004-i3908-p02a-small-readers/README.md)
share a second callee. In each complete 117-byte FDE, R14 points to
RSP+64 and supplies RDI for the collect call. The caller then passes R14
in RSI to the builder and restores its saved output pointer to RDI.
A scan for E8/E9 bytes targeting either selected function in .text finds
only the two builder calls below and the E8 at 0x4dbf38c to deduplication.
The checker verifies their positions in the bodies. This scan cannot
exclude indirect references.

| Reader | Collect | Builder call |
| --- | --- | --- |
| 0x54a8780 | 0x54a87da to 0x5b335f0 | 0x54a87e5 |
| 0x54a8800 | 0x54a885a to 0x5b339a0 | 0x54a8865 |

At 0x4dbf37f the builder skips sorting for zero or one input. It uses
insertion sort through 20 rows and the stable sort slot at 0x64e8148
from 21. Deduplication runs before the size decision. At 0x4dbf39c
the **remaining** count selects a shrunk deque through 64 and tree from
65. For the tree the end pointer is data plus 48 times count, and
the output starts with the high bit alone. The deque path starts with
head zero and calls shrink_to with minimum zero.

At 0x5b2c9e0 the deduplication loop compares 16 bytes and four more at
offset 16 across a 48-byte stride. The equal case exchanges the rows
and frees the older value's backing store if present. Its capacity at
row offset 24 is scaled by 16 at 0x5b2ca70 and 0x5b2cb59. The probe
models a 20-byte key and a vector of two-word elements. Stable sorting
and swapping before discarding an equal row preserve the last value per
key. This interpretation does not determine the nominal key, element
fields, or meaning of the collected rows.

## Implementation and comparison

Two clean builds agree on all nine functions including symbol names,
relocations and unwind data. The checker starts at the private rows_map
symbol, follows its actual operand symbols to the seven definitions in
the same build, then follows the shrink guard. The allocator stand-in
forwards reallocation separately. The comparison uses each complete
STT_FUNC and complete target FDE. Only the first two rows are new.
The first is allocated to exchange based on the two readers and the
previous L1Map builders. The second is a rust-alloc dependency.

| VA | Role | Raw | Outside fields | Placed | CIE / FDE / LSDA bytes |
| --- | --- | --- | --- | --- | --- |
| 0x4dbf360..0x4dbf473 | L1Map builder | 245 | 239/239 | 275/275 | 32 / 60 / 32 |
| 0x5b2c9b0..0x5b2cb79 | Vec dedup_by | 451 | 449/449 | 457/457 | 24 / 76 / absent |
| 0x5164630 | BTreeMap from_iter | 339 | 336/336 | 372/372 | 32 / 68 / 28 |
| 0x580a550 | deque shrink_to | 351 | 344/344 | 376/376 | 32 / 72 / 20 |
| 0x53e7f20 | insertion sort | 300 | 300/300 | 304/304 | 24 / 80 / absent |
| 0x4f43fc0 | driftsort_main | 250 | 249/249 | 277/277 | 32 / 88 / 20 |
| 0x4df0d10 | deque drop | 281 | 281/281 | 293/293 | 24 / 100 / absent |
| 0x4defb40 | vector drop | 120 | 120/120 | 128/128 | 24 / 76 / absent |
| 0x57c0250 | shrink guard | 142 | 140/140 | 148/148 | 24 / 52 / absent |

bodies.bin holds the unplaced symbols. census.json retains target bytes,
object fields, helper bindings, xrefs, alternate destinations and exception
records. All map probe code operands are four-byte PLT32 or GOTPCREL with addend -4.
Placement uses observed call or slot addresses and S+A-P. The checker
verifies RELATIVE addends and GLOB_DAT imports separately. It places the
CIE personality pointer, CIE distance, code and LSDA displacements and
compares the complete records. The builder's LSDA covers the dedup call
and large sort with pad +256 (vector drop). The shrink interval
[+156,+168) uses +235 (deque drop). Shrink's allocation error interval
[+297,+311) uses +355, which calls the guard before resuming unwind.

Flipping the low bit of each body byte in turn, extending or truncating
the body, substituting each operand symbol with an unrelated name and
changing each addend are rejected. Rebuilding with eight-byte elements
preserves the builder bytes and field offsets but changes dedup offsets
+195 and +428 from 4 to 3. This rules out that width for the joint model.

Among equal-length FDEs, 0x3cc5ab0 and 0x4dbfd70 match the builder
outside operands but both call other dedup functions. 0x2319070 matches
the dedup pattern and uses the same free slot. None receives credit.
The split bridges, deeper tree and sort callees, runtime allocator,
unwinder, whole-link data, indirect calls, vtables and full component
denominator remain open here.

## The two collectors and their cleanup

A second probe in collect/ uses the vendored Rayon 1.10.0 and IndexMap
2.7.1. It passes a borrowed three-word context to filter_map over
par_keys. The filter is modeled below. The input model supplies
96-byte buckets and the output model is the same 48-byte row as above.
The evidence supports the collector layout. It does not identify the
original iterator chain by itself.

| Collector FDE | Split bridge | Raw | Outside fields | Placed | CIE / FDE / LSDA |
| --- | --- | --- | --- | --- | --- |
| 0x5b335f0..0x5b33991 | 0x5b389b0 | 870 | 857/857 | 929/929 | 32 / 164 / 68 |
| 0x5b339a0..0x5b33d41 | 0x5b3aea0 | 869 | 857/857 | 929/929 | 32 / 164 / 68 |

Two clean builds agree. Each collector starts with an empty output
vector with pointer 8. It obtains the worker limit, calls its bridge
at +178 and sums chunk lengths at node offset 16 along links at +24.
A nonzero sum reaches the reserve path with alignment 8 and stride 48.
The copy at +518 scales both the destination index and the copy count
by 48. Cleanup advances by 48 and scales the nested capacity by 16.
The reserve call at +591 has landing pad +826, which releases the
current chunk, remaining list and output vector. The initial reserve at
+816 has pad +892 for the list and output. All three direct vector
cleanup calls bind to 0x5b163d0. The vector destructor from the map
build places there too. That is a cross-build layout check.

The collector has 18 four-byte operands, including a PC32 reference
at +251. The checker follows its object Location's absolute relocation,
verifies the target RELATIVE addend at 0x64bcae8 and compares the
85-byte accum.rs path plus terminator at 0x43dae7 and line 204 column 1.
The same source body is tested at both caller-selected sites. Only
0x5b335f0 is registered, under vendored-crates. The bridge binding at
+179 is the only differing destination. Each is an observed placement
of the unresolved bridge role. Neither bridge is claimed.

## What survives the scan

The two 2,694-byte bridge FDEs start at 0x5b389b0 and 0x5b3aea0
and end at 0x5b39436 and 0x5b3b926. bridge.py decodes 577 instructions
per body, checks local jump destinations, and compares the two target
bodies. It compares all 36 direct call and RIP-relative fields by decoded
destination and every other byte literally. Only the call at +0x810
changes destination (0x59ee530 vs 0x59ee920). The three register calls
are through R14, loaded from the release slot at +0x86a. Both LSDAs
agree over 112 bytes. bridge.json retains both original bodies, slots,
Location paths, unwind records, and the full one-unit source comparison.
Five independent mutations (tag displacement, both amount slots, join
and resume) and a one-byte truncation fail the twin check.

Observed offsets are relative to the first bridge, shared by both.
The serial path at +0x4d advances by 96. At +0xec it reads byte 68,
and takes 20 bytes at 72 (16 plus 4). The decision at +0x111 gives
the following cases for boolean flags. A skipped input advances to
the next row without reaching the DEX loop.

| Byte 68 | Condition to proceed |
| --- | --- |
| 0 or 1 | never |
| 4 | byte +0x148 is zero |
| 2, 3 or above 4 | byte +0x149 is zero |

This is a layout inference. The probe puts the tag and user together
in an IndexMap key with an opaque seven-word value. The compiler then
reads the observed offsets. A 20-byte key and a 64-byte value with the
tag at value offset 60 instead read bucket byte 60 in the one-unit build.
The original key/value boundary and enum domain are unknown.

The serial scan implements the predicate also found in
[holding](../RE-004-i3908-b10-cap-count-scan-and-amount/README.md).
It reads a vector from the second context word, stepping by 0x510.
At +0x1a3, kind 2 excludes the user behind DEX +0x4a0 at offset
0x70 if the index is below 110 and +0x378 differs from the high-bit
sentinel. The next path checks each asset and skips the
DEX for a zero byte at info +0x1c. With zero assets it still reaches
the amount calculation. The calls at +0x253 and +0x415 both use
0x64e7178 (RELATIVE to 0x447c3b0), passing the DEX, a user copy,
4 and the byte at +0x509. Signed results through zero are skipped.
The first positive result allocates 64 bytes and stores index and
amount, with capacity four. The second loop appends further pairs,
reserving with alignment 8 and stride 16 on exhaustion. No first
positive result means no output row. The stores from +0x5f0 put
the user and vector in a 48-byte row, consistent with the map model.
These observations resolve the two-word value layout conditional on
the inferred DEX and user names. The amount function is an external
boundary.

One codegen unit inlines both DEX loops but also inlines worker
lookup. Two independent builds agree at 2,874 bytes versus 2,694,
an extent mismatch. No bridge bytes receive credit. For a narrower
instruction check bridge.py compares the two asset loops at target
+0x270 and +0x430 against object +0x280 and +0x4a0. All 37 instructions
agree in each case after naming three registers (divisor, DEX index
and asset index), mapping local branch targets to instruction indices
and annotating four exits (amount, add overflow, unwrap failure,
skip). This ignores branch encoding length. Changing the +0x1c field
offset in each of the three comparisons fails. The overflow Location
is asset/pdi.rs line 32 column 14, and unwrap uses perp_meta.rs line
163 column 38. The tag branches, register allocation, join calls,
error handling, data placements and unwind records are outside that
instruction comparison. Next isolate the worker lookup and folder
inlining decisions without changing the matched collector.

## Reproduce

From repository root on Linux x86-64, Python 3.12.3, pyelftools 0.33,
rustc 1.95.0 (59807616e, LLVM 22.1.2). For the map the script runs cargo +1.95.0
rustc -j 1 --quiet --release --offline --locked -p exch --lib with
-Csave-temps, ThinLTO, opt-level 3, overflow checks and 16 codegen units.
RUSTFLAGS="-C link-arg=-Wl,--unresolved-symbols=ignore-all" permits
unresolved boundaries. The collector build uses the same command with
-j 3, the collect manifest instead of -p exch and -Ccodegen-units=8.
The bridge replay uses Capstone 5.0.7 and the same collector command with
-j 2 and -Ccodegen-units=1.
Only object code is compared.
Build from the packet in this checkout with the vendored paths as
listed. Staging through a symlink to src changed Rust symbol suffixes
in both JSON archives. Rebuilding here retained the bodies and log
results. The archived records retain the in-tree symbol names.

    p=research/work-items/RE-010-i3919-exchange-scan-map
    python3 "$p/census.py" >work/scan-map.log
    cmp "$p/offline.log" work/scan-map.log
    python3 "$p/bridge.py" >work/scan-bridge.log
    cmp "$p/bridge.log" work/scan-bridge.log
    (cd "$p" && sha256sum -c MANIFEST.sha256)
    objdump -d -Mintel --start-address=0x4dbf360 --stop-address=0x4dbf473 artifacts/node/115/hl-node
    objdump -d -Mintel --start-address=0x5b2c9b0 --stop-address=0x5b2cb79 artifacts/node/115/hl-node
    objdump -d -Mintel --start-address=0x5b335f0 --stop-address=0x5b33d41 artifacts/node/115/hl-node
