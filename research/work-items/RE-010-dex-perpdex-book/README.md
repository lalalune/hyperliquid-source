# RE-010 #3920 · Which book cleanup does PerpDex JSON call?

DEX registry investigation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
One rust-core dependency window under foundation. No first-party credit
or gate change. Base a9c635cb0c. Static ELF VAs with exclusive ends.

## Evidence

The [prior decoder](../RE-010-dex-perpdex-json/) reproduced 0x4042ae0
but its book drop was 775 bytes. The rel32 operands at +3345, +3761,
+8341 and +8641 all lead to **0x3d964d0..0x3d967d8**. The new probe
resolves those same four symbol references to one 776-byte STT_FUNC.
Another unit emits an 837-byte drop of the same type. Selecting by type
alone would be ambiguous. The parent and three prior companion bodies
are unchanged byte for byte.

FDE 0x1267f00, CIE 0x103d604, LSDA 0x30a404. Of 776 bytes, 666 match
raw and all 660 outside the 29 four-byte PC32, PLT32 and GOTPCREL
fields match. All addends are -4. [census.json](census.json) retains
the offsets, destinations, hashes, comparison and exception records.
The independently compiled [body](bodies.bin) is unplaced.

| Instruction VA | Observation | Layout inference |
|---|---|---|
| 0x3d964de and 0x3d96541 | loads at +0xa8 and +0xc8 | two price maps |
| 0x3d96597 and 0x3d965e6 | table at +0x18 and allocation at +0 scaled by 24 | order ID index |
| 0x3d965e2 and 0x3d96605 | +0x38 passed to 0x3d90bd0 | client ID tracker |
| 0x3d9660a and 0x3d96630 | pointer at +0x88 and stride 0x110 | slab entries |
| 0x3d9663c and 0x3d96658 | skips tag 2, tests second buffer at entry +0x78 | vacant slot and optional builder |
| 0x3d96692 and 0x3d966d3 | +0xe8, 0x70 bytes per deque row | user map |

## Implementation and controls

[build.py](build.py) reuses the locked MIT PerpDex build and substitutes
the OrderCore through Book definitions of the
[p08 layout probe](../RE-001-node115-p08-book-drop/). It derives Default
on CloidTracker and remaps the hashbrown path. This tests optional order
size and priority, a default tracker and a user row holding a set, deque
and one map. The earlier layout used 0x108-byte slots and a 0x88-byte row.
The types and conversion from serialized user state remain hypotheses.
No claim of behavioral equivalence for that conversion.

The [verifier](census.py) follows the actual object symbols for all nine
Rust callees. They match 1,974/2,238 raw bytes and qualify outside their
own fields. Their registrations remain unchanged. CIE, CFI with zero
padding and applicable LSDA checks cover all ten bodies. The two PC32
references resolve to hashbrown raw/mod.rs at 2489:9 and 169:43,
including the absolute path through dynamic relocations. GOT slots
bind sdallocx and two panic routines. The prior parent replay checks
the shared resume PLT import. Replaying measured placements reproduces
the body. It does not predict the link layout. Omitting each field in
turn fails. A one-bit change at each byte fails placement and survives
masking only inside fields. A shifted start fails.

## Reproduce

From the repository root on Linux x86-64 using Python 3, pyelftools 0.33
and Rust 1.95.0, with fresh work directories

~~~sh
p=research/work-items/RE-010-dex-perpdex-book
(cd "$p" && sha256sum -c MANIFEST.sha256)
for k in a b; do
    python3 "$p/build.py" work/d82$k
    python3 -B "$p/census.py" work/d82$k >work/book-$k.log
    cmp "$p/offline.log" work/book-$k.log
done
objdump -d -Mintel --start-address=0x3d964d0 --stop-address=0x3d967d8 artifacts/node/115/hl-node
~~~

Offline locked release, four jobs, checked overflow, v0 mangling,
save-temps and a ThinLTO final link with 16 codegen units. Neither
probe nor node runs. Both builds reproduced [offline.log](offline.log)
and the stored outputs. Numeric LLVM suffixes are removed in reports.
Regeneration uses the build directory followed by --write, then
census.py --register and make catalogue.

## Remaining gaps

The parent now has 24/38 other helper targets qualifying locally.
The log retains all 14 gaps. Deeper placements, allocator behavior,
original source and whole-component scope remain open. Next determine
why 0x3f81d30 needs 735 bytes while this build gives 719.
