# RE-012 #3921 · How do the L4 builders append orders outside the two sides?

Info API on Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Replayed on 2af0f49cbd with the side and collector packets. All addresses are ELF VAs, ends exclusive.
Two complete FDE comparisons, both unmatched. No registry or gate change.

## Observed edges

The two [book dispatchers](../RE-004-node115-wave20-fp-l1-census/)
at 0x2c6ecb0 and 0x2c6edc0 branch on RDX equal to one. That path
computes a 288-byte index stride and calls the spot builder at
0x2c6ecf3 or 0x2c6ee03. The other path reaches the perpetual builder
at 0x2c6ed4d or 0x2c6ee5d. The [perpetual lookups](../RE-007-node115-dex-registry-logic-byte-matches/)
at 0x276e1a0 and 0x276e0d0 reject local indices at or above length
before computing the same 288-byte stride. Both dispatchers forward
the returned address through R15 to RSI. The four builder calls are all E8/E9 candidates in .text
and each is a decoded call in its dispatcher's FDE.

| Builder | FDE | LSDA | #115 bytes | Rust bytes | #115 / Rust call sites |
|---|---|---|---:|---:|---:|
| Spot 0x23dc4e0..0x23dcd7d | 0x1107adc | 0x21880c | 2205 | 2207 | 18 / 17 |
| Perpetual 0x23dcd80..0x23dd654 | 0x1107b30 | 0x218868 | 2260 | 2263 | 19 / 18 |

Each builder collects the [two sides](../RE-012-info-collector-order-115/)
at +0xa8 and +0xc8 through 0x22ef790 or 0x22ef4c0, then starts a
third vector. At 0x23dc58b and 0x23dce28 the builders read book +0xe8.
The code supports two forms of traversal at each nesting depth.

| Field | Ring path | B-tree path |
|---|---|---|
| Outer | 112-byte steps with value at +24 | 88-byte values at +8, 20-byte keys at +0x3d0, count at +0x4ae and edges from +0x4b0 |
| Inner at outer value +32 | 224-byte steps with value at +8 | 8-byte keys at +8, 216-byte values at +0x60, count at +0x9aa and edges from +0x9b0 |

The constants cross-check each other. Eleven 88-byte values after
the parent pointer end at 0x3d0. Eleven 20-byte keys end at 0x4ac,
where the two-byte parent index precedes the count. In the inner
node eleven keys end at 0x60 and eleven values end at 0x9a8.
The independent Rust model uses a 20-byte user key and an unsigned
64-bit order ID. The inferred account and order names and the opaque
fields in [snapshot.rs](snapshot.rs) are provisional.

Spot passes the order to [0x23e02c0](../RE-012-info-spot-trailing-115/)
at 0x23dcbe4. Perpetual loads book +0x110 at 0x23dced9. At 0x23dd47d
it compares the **low dword** at the order pointer with 2. Equality
advances the pointer by eight and calls [0x23de9f0](../RE-012-info-order-slab-115/)
at 0x23dd49e. Inequality keeps the pointer intact and calls 0x23ddd90
at 0x23dd4c3 with the saved market word. Both paths copy a 168-byte
row, prepend the outer key, clear a dword at entry +192 and append
200 bytes. The return stores place the pair at +0 and the third
vector at +48, with its length at +64. The last dword written in
the temporary is modeled as the tag of an absent optional value.

## Two-unit comparison and controls

[verify.py](verify.py) verifies the file digest, complete decoded
extents, calls, layout operands, unwind paths and Rust STT_FUNC
sizes. [comparison.json](comparison.json) preserves both raw pairs,
the 21 and 22 object relocations, call destinations, CFI, exception
tables and mutation sites. Neither extent agrees. No padding, trimming,
alignment score or masks. No helper, dispatcher or twin credit.

The object splits the perpetual test across the ring and tree paths
at +0x573 and +0x725. The node merges them before testing. Walking
the two successors for 0, 1, 2, 3 and 0xffffffff verifies the payload
adjustment and renderer choice. This checks the branch even for values
whose validity as orders is unknown. Compiling a tag-1 control changes
exactly the two immediate bytes at +0x575 and +0x727. Spot remains
identical. Nine altered stride operands in each target body and the
altered target tag are rejected independently.

A second control sets LLVM's aggressive tail duplication threshold during
block placement to two instructions. This preserves a single comparison
at +0x705 and places the normal call at +0x73e before the trailing call at
+0x763, as in the node. The stack allocation remains 16 bytes too large.
The 2,264-byte perpetual and 2,191-byte spot bodies still differ in extent.
The control has its own full bytes and relocations in comparison.json.
This isolates a code generation effect without inferring original flags.

The common CIE at 0x103d604 matches after personality placement.
The 84-byte FDEs differ. Relative to the start of CFI the spot
advance differs at byte 35. Perpetual also differs at 20 and 59,
where the compiled stack allocation is 16 bytes larger. Each 92-byte
exception table has 14 site ranges with different offsets. In
particular the compiler shares a cleanup panic site across first-side
and final-vector drops. The target has three cleanup panic calls
where Rust emits two. Failures in second-side collection, rendering
and growth reach three distinct landing pads in each body. See the
[side cleanup packet](../RE-012-info-l4-sides-115/) for the pair drop.

## Panic data and cleanup paths

[edges.py](edges.py) follows each builder's four PC32 data fields
through the other codegen unit to two 24-byte Rust Location records.
The corresponding LEAs are 0x23dcce1, 0x23dccf0, 0x23dccff, 0x23dcd0e
and 0x23dd5b8, 0x23dd5c7, 0x23dd5d6, 0x23dd5e5. Each group alternates
between 0x642fbc0 (534:47) and 0x642e318 (161:36). Each call uses
0x64df830, a RELATIVE slot for 0x1680c10. The two data objects match
after placing each R_X86_64_64 path pointer at 0x43a956 and applying
the target RELATIVE addends at image base zero. All 95 bytes of the
Rust 1.95.0 alloc collections/btree/navigate.rs path and the following
NUL match. The checks reject a low-bit change in each byte of each
record and a one-byte shift of either path. These eight uses account
for two records and one string.

[edges.json](edges.json) also records the call sequences from the
landing pads. On failure collecting side two, only side one is
dropped (0x2314e30). Renderer failure drops the third vector
(0x243acd0), then both sides (0x242aff0). Growth failure first drops
the pending row (0x2437740), then takes that same cleanup path.
All three paths pass the saved exception to 0x63f0a50. Both builds
preserve these sequences. For perpetual the compiled first-side,
pending-row and pair stack offsets are each 16 bytes higher. The
third vector sits at +0x38 in both objects versus +0x48 in spot
and +0x40 in perpetual. An action-1 landing pad for a failure in
the first drop is shared with the final vector and pair in the
object. The node gives the first drop its own panic call.

Using the separate two-unit [side drop build](../RE-012-info-l4-sides-115/),
one vector symbol matches 0x2314e30 and 0x243acd0 (170/194 raw each,
six fields), and one row symbol matches 0x2437740 and 0x230af10
(253/297 raw each, eleven fields). All four place exactly including
exception metadata. Both vector bodies and both row bodies call
0x230af10. The latter has recursive calls and 0x2437740 calls its
twin. No new helper credit. The matching code comes from the separate allocator
build. The builder rlib has different drop glue.

## Separate projection and side helpers

The three-unit build (`--cfg split`) puts the pair construction in
`sides` and passes the user by value to a non-generic `project`.
It also drops the inline hint on `SmallMap::iter`. This is a source
experiment, with no change to the target layouts or rendering rules.
The compiler inlines both helpers. The resulting objects reproduce
all 18 and 19 call roles in order and give the first-side drop its
own nested panic call. The cleanup checks in [edges.py](edges.py)
follow the landing pads again with this arrangement. The first-side,
row, third-vector and pair stack offsets now agree in both builders.

**Perpetual.** The 2,260-byte symbol matches the FDE extent.
All 19 call offsets agree. At +0x6e2..+0x706 the ID load, 20-byte
user copy, single tag comparison, conditional jump and payload bump
are byte-identical. The split tag-1 control changes just +0x6ff.
The normal call is at +0x71e, the trailing call at +0x743. The
84-byte FDE agrees after placing the CIE back-reference, initial PC
and LSDA pointer. The 92-byte LSDA is raw equal. Of 2,260 code bytes,
1,462 are raw equal and 1,547 agree after 23 placements. The 713
remaining differences span +0xbb through +0x7cd inclusive. For
example the first tree load at +0xbc writes RCX instead of R8.
The renderer return pointer is in RBX instead of R14 at +0x706.

**Spot.** The 2,202-byte symbol is three bytes short. The tag-1
control leaves it unchanged. Its 88-byte FDE has four extra zero
bytes at the end and a different CFI advance at byte 35. The LSDA
still has 14 ranges with different boundaries. No full-body alignment
or score is assigned.

**Cleanup.** The four B-tree panic sites begin a contiguous 156-byte
suffix in each builder. For spot the object starts this region at
+0x7fe and the node at +0x801 (0x23dcce1). Here 95 bytes are raw
equal, all 156 agree after 16 placements. Perpetual starts the
region at +0x838 (0x23dd5b8) in both and all 156 agree after
placement within the full comparison. The last eight LSDA ranges
including actions and landing pads correspond by the same suffix
offset. These regions are diagnostic only and receive no separate
credit. [edges.json](edges.json) stores both complete split symbols,
placements and residuals. Each field uses the corresponding call or
Location VA plus the ELF addend of −4 minus the field VA. Increasing
each destination by one independently changes the result in all 39
trials. No register, stack, branch or alignment differences are masked.

## Reproduce

Run at repository root with fresh outputs. The sysroot-only Rust 1.95.0
probe uses the MIT [row type](../RE-006-i3915-perp-rows/row.rs).
The calls across the four renderer and collection boundaries remain
unlinked. No node or object execution. The side drop probe also needs
the locked allocator dependencies available offline. [offline.log](offline.log)
records versions, hashes and both runs.

```sh
set -eu
p=research/work-items/RE-012-info-l4-builders-115
(cd "$p" && sha256sum -c MANIFEST.sha256)
rustfmt +1.95.0 --edition 2024 --check "$p/snapshot.rs"
make fde-index
s=research/work-items/RE-012-info-l4-sides-115
for d in work/i154/A work/i154/B; do
    bash "$p/build.sh" "$d"
    python3 -B "$p/verify.py" "$d"
done
for o in work/i154/A/{main,control,placement,split,wrong}/*.o; do
    cmp "$o" "work/i154/B/${o#work/i154/A/}"
done
bash "$s/build.sh" work/i153/A work/i153/deps
bash "$s/build.sh" work/i153/B work/i153/deps
python3 -B "$p/edges.py" work/i154/A work/i153/A
python3 -B "$p/edges.py" work/i154/B work/i153/B
```

Original build settings, complete allocator and panic implementations,
other indirect references, vtables and whole-component identity stay
open. Next isolate the outer tree and ring merge.
In the split perpetual build the zeroing of ESI at +0xc3 precedes
the root test. In the node EDX is cleared at +0xe3 after the tree
height load. Determine which iterator construction recovers this
order while retaining the exact unwind records.
