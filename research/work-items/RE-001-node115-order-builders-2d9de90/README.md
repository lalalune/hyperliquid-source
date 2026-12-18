# RE-001 #3906 · Which order builders serve the two books?

Foundation, Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline d4e978a37030a7aa8baf22749bcb4687f89b7bf8. Static only.

## Evidence

These are complete half-open ELF VA ranges from .eh_frame. Both compare
adjacent qwords 224 bytes apart at +0x50. The duplicate arm drops the rows.
The comparison at +0x105 splits at 64 elements, with the deque shrink
at 0x24d0c60 below or at the threshold and a tree collector above.
The sort compares against 21 at +0x1c9 and uses insertion sort at
0x26c8a00 on the short path. These operations and the five direct calls
from duplicate-key visitors support foundation SmallMap ownership.

| Range | Reader start → call | Collector | Sort slot → entry | Deque cleanup |
|---|---|---|---|---|
| [0x2d9de90, 0x2d9e0bd) | 0x27d4000 → 0x27d41e9, 0x27ffea0 → 0x2800095, 0x28010b0 → 0x28012b6 | 0x23a26f0 | 0x64e81a0 → 0x36f88f0 | 0x2de56d0 |
| [0x2d9e0c0, 0x2d9e2ed) | 0x27f5810 → 0x27f5a16, 0x280e570 → 0x280e759 | 0x23ac770 | 0x64e81a8 → 0x36f2d20 | 0x2de5730 |

[orders.py](orders.py) rechecks the spot_books and PerpDex paths with
the [spot probe](../RE-001-node115-spot-orders-27f5810/compare.py),
including the field strings, branch destinations and dispatcher chains.
It verifies the five caller hashes, call operands and compiled callee names
in that packet and [the perpetual case](../RE-001-node115-untriggered-map-27ffea0/).
The market names are inferences from those readers. No complete type or
wire-format claim follows from the order stride.

## Implementation and comparison

[src/orders.rs](src/orders.rs) instantiates both order models with
the existing SmallMap implementation, MessagePack and JSON, using jemalloc
and five local ThinLTO units. Both compiled functions are present together.
The earlier separate spot build compared the second builder without
registration. A four-unit standalone perpetual reader link produced
3,843 bytes instead of 557. Both are superseded here for comparison.

Two clean builds agree. Each function gives 515/557 raw and 513/513
equal outside eleven four-byte PLT32 or GOTPCREL fields with addend -4.
Totals are 1,030/1,114 raw and 1,026/1,026 outside 22 fields. There are
two different target hashes, **one** object body hash and two distinct
Rust instantiations with different relocation symbols at +308, +502 and
+539 (decimal). Neither function is raw-identical. The two ranges have
equal CFI to their respective objects, matching CIEs after resolving the
personality field, and 88 matching LSDA bytes. [census.json](census.json)
records the fields and helper outcomes, [bodies.bin](bodies.bin) holds
the raw objects and [offline.log](offline.log) records the replay. Both
one-byte shifts per body fail, as do all 1,114 individual bit flips with
destination checks. Swapping the targets passes masking and fails exactly
the three destination checks in the table.

## Helpers and gaps

The five-unit build matches shrink, insertion sort, vector cleanup at
0x2de0120 and both deque wrappers outside relocation fields. The vector
drop has two symbol aliases at one object offset. The wrappers share
0x24fc7a0. Both local stable sorts have the correct length but differ
at +103. Separate links of [the two retained builder pointers](src/retain.rs)
recover additional helper evidence without further registration.

- Four units reproduce both 258-byte stable sorts including unwind,
  the 333-byte deque loop and the 2,077-byte drift sorts at 0x3eb1520
  and 0x3e9b5a0. The four quicksort edges per sort point through
  0x64ea588 and 0x64ea400 to 0x4277ab0 and 0x42e9070 respectively.
- The local collectors are 3,140 bytes. At six linked units both are
  401 versus 376. The first 353 bytes match outside seven fields.
  The first mismatch is 48 versus eb at +353 in the exception path.
  Target cleanup calls 0x242d820 then _Unwind_Resume. The Vec helpers at
  0x22ce0d0 and 0x22ce530 match. The collector sort slots 0x64e5280
  and 0x64e55a0 lead to 0x36ec220 and 0x36eefe0, distinct from both
  builder sort entries. Neither collector earns a match.

The helper profiles do not establish a joint final link. Deeper calls,
allocator and panic implementations, full vtables, object placement and
whole-ELF identity remain open. No gate change. Next isolate the unwind
difference at 0x23a2851 and 0x23ac8d1 and compare bulk tree construction
at 0x1ce1710 and 0x1d2bcd0.

## Reproduce

Linux x86-64 from the repository root, with rustc 1.95.0, Python,
pyelftools, capstone and binutils. [build.sh](build.sh) uses the spot
probe's locked offline dependencies and records the exact compiler flags.
No executable runs. The optional check.sh argument replays existing build
directories 1 and 2. Omit it for two fresh builds.

```sh
p=research/work-items/RE-001-node115-order-builders-2d9de90
bash "$p/check.sh" >work/orders-replay.log
cmp "$p/offline.log" work/orders-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
for a in 2d9de90 2d9e0c0 23a26f0 23ac770; do
    objdump -d -M intel --start-address=0x$a --stop-address=$((0x$a+557)) artifacts/node/115/hl-node
done
```

Regenerate with `python3 "$p/orders.py" BUILD_DIR --write` using a single
build directory. Register with
`python3 research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --register`
followed by `make catalogue` and `python3 tools/byte_window_overlaps.py`.
