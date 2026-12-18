# RE-008 #3928 · Recover both cleanup paths of the 208-byte row constructor

Staking inventory residual, Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference a7f5310aad. Static only. All addresses are ELF VAs, ends exclusive.

## Evidence

The [mapped inventory](../RE-008-node115-staking-mapped-inventory/inventory.tsv)
brackets 0x3bcbc80 between two registered map constructors. That made
it a staking lead. The [book user conversion](../RE-001-node115-residual-book-user/)
landed during this investigation. Its 0x38cf3b0 writer calls the
[owner clone](../RE-008-staking-row-clone-39161e0/) then 0x38774d0.
The four serialized fields and both cleanup sizes support **orderbook**
allocation. The tag-2 projection is consistent with a second map of
trigger orders. Exact order types and market identity are unproved.
This resolves a staking inventory lead without staking byte credit. [Row deduplication](../RE-008-node115-l1map-row208-dedup/) already
placed 0x3d9a9c0 but left its 346-byte callers at 333 or 340 bytes.

At 0x38775b2 the function beginning at 0x38774d0 calls
[0x3bcbc80, 0x3bcbdda). The constructor copies 72 bytes from RSI and
passes the copy to 0x3dd2890. This collector steps 224 bytes on its
ring path at 0x3dd28fe, calls 0x37c8e10 for the tree and uses 0x38de120
for selection. At 0x38de134 the selector tests a 32-bit tag against 2.
The other arm writes 2 to the output at +8. The selected path copies
a key, clones dynamically sized fields and writes output up through
+0xc9. The Rust input and output records in probe.rs are layout probes.
In particular Option<u64> models a niche. This does not establish the
field type or validity of the other words.

The constructor skips sorting below two rows. For 2 through 20 it calls
0x43722b0, otherwise the indirect call at 0x3bcbd9f goes through
0x64e7fe8 to 0x36e1df0. The dedup call at 0x3bcbce6 precedes the
comparison at 0x3bcbcfa. More than 64 surviving rows selects 0x387f690
with end pointer computed by multiplying length by 208. At most 64
selects 0x4564d10 with a zero lower bound. Cleanup calls to 0x3cf9d80
and 0x3cf4040 use different stack slots. Both have their own E8 to
0x63f0a50 at 0x3bcbdba and 0x3bcbdd5. The panic-in-cleanup slot resolves
to 0x1680cab.

## Implementation and comparison

probe.rs uses the MIT allocator declarations and stable-sort, swap-on-equality
algorithm from [batch 25](../RE-008-node115-staking-identity-batch-25/).
It consumes a filtered ring/tree iterator and uses real vector fields from
the earlier dedup layout. Moving the sorted rows to an immutable binding
inside from_iter reproduces the two resume paths. Removing the binding
keeps the 346-byte extent but changes load order and instructions. This
source structure is sufficient, with no claim of uniqueness.

| VA | Role | Raw equal | Placed | RELA fields | LSDA bytes |
|---|---|---:|---:|---:|---:|
| 0x3bcbc80 | constructor | 308 | 346 | 11 | 48 |
| 0x3d9a9c0 | keep last | 982 | 1002 | 5 | 0 |
| 0x43722b0 | insertion sort | 252 | 256 | 1 | 0 |
| 0x3cf9d80 | deque cleanup | 77 | 92 | 4 | 12 |
| 0x3cf4040 | vector cleanup | 151 | 159 | 2 | 0 |

Only the first row is new. The same rlib supplies all five bodies through
the compiler's relocation symbols. Each PLT32 or GOTPCREL field starts
at zero with addend -4. census.json retains the offsets, symbols, direct
destinations or slot VAs, raw and placed bytes, CIEs, FDEs and LSDAs.
S+A-P reproduces every byte. No non-relocation mask. CFI agrees with
no extra padding. The main FDE at 0x1240bd0 links to CIE 0x103d604 and
LSDA 0x2f6400. The personality slot and dynamic memcpy symbol are checked.

Six complete FDEs agree outside the eleven fields. Only 0x3bcbc80 has
this full edge set. The peer 0x3bcb1f0 reached from 0x3877722 also places
with a different collector, tree, sort slot and deque cleanup. It gets
no additional registration here. The other four are leads only.

The minimum-size and promotion tests cover empty, 1/2, 19/20/21 and
63/64/65 surviving keys with duplicates and rejected tags. A threshold
change breaks the constructor. Keeping the first record leaves its
unrelocated code identical but changes dedup from 1002 to 342 bytes.
Every code byte is mutated separately and each destination shifted.
Truncation and shifted starts are rejected.

## Reproduce

From repository root on Linux x86-64 with rustc 1.95.0 (59807616e),
GNU ar, Python 3.12 and pyelftools 0.33. FLAGS, RLIB and THIN in census.py
give the exact invocations. Two independent rlib builds use 16 CGUs and
import limit 50. Temporary objects go under work/. Only the independently
compiled Rust tests run, with the system allocator. No target execution.

~~~sh
p=research/work-items/RE-008-staking-row208-3bcbc80
elf=artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x38774d0 --stop-address=0x38777b0 "$elf"
objdump -d -Mintel --start-address=0x3bcbc80 --stop-address=0x3bcbdda "$elf"
objdump -d -Mintel --start-address=0x3dd2890 --stop-address=0x3dd2bf9 "$elf"
objdump -d -Mintel --start-address=0x38de120 --stop-address=0x38de448 "$elf"
python3 -B "$p/census.py" >work/row208-replay.log
cmp "$p/offline.log" work/row208-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
~~~

## Remaining gaps

Four other immediate helpers differ in the same build. The collector
has 144 differences outside relocations at length 873. A separate ThinLTO
build reduces these to ten REX bytes involving RBP and R13. No register
normalization or credit. Tree construction, shrinking and driftsort
measure 404/376, 363/354 and 226/252 source/target bytes. Full selection,
transitive helpers, allocator implementation, data and whole-component
identity stay open. Next isolate the allocation and iterator register
choice in the collector at +302. No gate change.

## Follow-up · 0x3dd2890 collector and 0x38de120 selector

Reference 6d14818757. Same target and coordinates. The map calls the
collector at 0x3bcbcbe. Its FDE covers [0x3dd2890,0x3dd2bf9).
0x3dd2939 and 0x3dd2abf both call [0x38de120,0x38de448). The first
successful selection triggers an allocation of 0x340 bytes, space for four
208-byte rows. At capacity the later path passes 8 and 208 as the layout
to 0x43bd910. The two cleanup helpers at 0x3d84150 and 0x3d862a0 release
one row and a vector of rows respectively.

The selector compares the low 32 bits at RCX with 2. Rejection writes the
64-bit value 2 at output +8 and jumps to the epilogue. On selection the
key comes from RDX. Two distinct clone operations are visible.

| Source offsets | Size calculation | Empty / absent | Allocation and copy |
|---|---|---|---|
| pointer +0x40, count +0x48 | multiply by 8, upper 3 bits checked | 8 as empty pointer | 0x38de1bb, 0x38de1f4 |
| pointer +0x68, count +0x70 | multiply by 32, upper 5 bits checked | +0x60 equal to 1<<63 skips nested allocation, present empty uses 8 | 0x38de2a1, 0x38de2d8 |

Both paths compare byte size against 0x7ffffffffffffff8. On the second
error path the landing pad at 0x38de422 tests the first allocation's
capacity before calling through 0x64df4a0. The union of destination stores
on the selected paths covers [0,148), [152,187) and [192,202). This is
static instruction coverage. Inactive optional storage may be undefined.

layout.rs models two owned vectors, a nested payload, and separately
copied scalar fields. Tag, pointer-shaped metadata and the divisions
of the trailing bytes are hypotheses. This metadata pointer is never dereferenced
by this model. The three tests cover tags 1/2/3/258, absent vs present
empty payloads, independent mutable copies, wrapped rings, capacity 4/5
and promotion 64/65. The constructor still places with this refined
record. The selector checker decodes both bodies independently with
Capstone 5.0.7. It tests the reject write, both scale and overflow
checks, call order and store spans. It rejects seven single-byte edits.
A compiled tag-3 variant changes the predicate.

~~~sh
p=research/work-items/RE-008-staking-row208-3bcbc80
python3 -B "$p/projection.py" >work/row208-projection.log
cmp "$p/projection.log" work/row208-projection.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
~~~

projection.json retains both builds' reproducible comparison result for
each profile, raw and placed bodies, all RELA destinations and ordered
store sites. Import limit 50 gives 792 raw equal bytes at 0x3dd2890 and
ten differing REX prefixes after 18 placements, exchanging RBP and R13
after allocation. CFI and all 44 LSDA bytes agree. No register mask.
The complete FDE scan for this size finds exactly four candidates with
at most ten differences outside the fields. 0x3db5f20 shares every
destination. 0x5b8c720 and 0x5ba4e70 call a different selector. None
receives credit. In this build the selector measures 677/808 bytes
and the tree step measures 505/537. Growth and both drops place with
matching CFI (142 + 62 + 159 bytes, seven fields, already registered).

At import limit 100 the selector measures 808/808 with 222 raw equal
bytes. Its nine calls resolve in order but 566 bytes differ after
placement. The collector expands to 1410 bytes. These are separate
negative comparisons. Selector unwind equality, the original record
types, nested payload semantics and transitive helper closure remain
open. Next test whether the vector pointer and the scalar from +0xa0
can retain the observed register lifetimes across the first allocation.
