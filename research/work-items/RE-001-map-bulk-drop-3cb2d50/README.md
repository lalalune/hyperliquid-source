# RE-001 #3906 · How do five L1Map constructors reject duplicate rows?

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree affe9dfab1. Static comparison of six
[foundation candidates](../RE-001-node115-foundation-mapped-inventory/inventory.tsv).
No progress gate change.

The 104-byte row at 0x3cb6f00 and the visitor at 0x37aecb0 are controls
for `node115-alloc-p03-rows-3cb6f00` and `node115-foundation-l1-map-serde-37aecb0`.
Only the other four constructors receive new registrations. They add
2,082 bytes, 1,890 raw and 1,866 outside fields.

## Evidence

ELF VAs, exclusive ends from complete .eh_frame FDEs. Each constructor maps to a
separate compiler function. The last column excludes compiler relocation
fields. [census.json](census.json) contains five checked direct calls per
constructor, callee bindings, raw hashes, symbols and unwind bytes.

| Start | End | Pair bytes | Raw equal | Outside fields |
|---|---|---:|---:|---:|
| 0x3cb2d50 | 0x3cb2f6b | 112 | 489/539 | 483/483 |
| 0x3cb3940 | 0x3cb3b05 | 40 | 410/453 | 405/405 |
| 0x3cb53f0 | 0x3cb5621 | 208 | 511/561 | 505/505 |
| 0x3cb6f00 | 0x3cb710b | 104 | 473/523 | 467/467 |
| 0x3cbaa40 | 0x3cbac51 | 168 | 480/529 | 473/473 |

At 0x3cb6f49 the loop compares 16 bytes at offsets 0 and 104 and
four bytes at 16 and 120. The stride is 104, with the same 20-byte
comparison at strides 112 and 208 in the first and third rows. Equality
takes the cleanup path. At 0x3cb6f9d the call to 0x3d86960 is inside
the loop that advances by 104, with another call on unwind. At 0x3cb6faa
the unique path compares the count with 64. Counts above 64 reach
0x3885680 and smaller counts including 64 reach 0x4569f90.
The sort branch at 0x3cb7068 compares against 21 and selects the
direct insertion sort or a GOT call through 0x64e83b8.

The 168-byte case compares one qword at 0x3cbaa8c. The 40-byte case
compares three dwords at 0x3cb3a0a, 0x3cb3a11 and 0x3cb3a19. Its
duplicate branch calls 0x3da3c10 once for the vector. That distinction
is also visible in the exception tables of 60 bytes for the per-row
cleanup and 32 for this vector case.

## JSON sequence visitor at 0x37aecb0

The same two builds also reproduce the caller at 0x37aecb0..0x37aef1d.
Reader call 0x3c92c81 reaches this visitor. The load at 0x37aecff
puts the memcpy import from 0x64df508 into r14. The visitor uses
168-byte pair strides and calls 0x3cbaa40 at 0x37aee36. The failure
path references `duplicate key` at 0x79dce8 and calls 0x46f3240.

The three pair drops have a common demangled name. The object retains
two distinct LLVM symbols. Offsets 321 and 544 refer to the same symbol
and reach 0x3d94e40, also called by the constructor. Offset 498 uses a
different copy and reaches 0x36e0490. The comparator checks these
bindings separately and retains the full source names. Neither drop
body gets credit here. The visitor matches 558/621 bytes raw, 553/553
outside 17 PC32, PLT32 and GOTPCREL fields, with 72 equal LSDA bytes.

## Implementation and comparison

[models.rs](models.rs) instantiates the independent
[SmallMap constructor](../RE-002-node115-elf-json-small-map/small_map/src/build.rs)
in the existing locked probe. In a temporary copy [build.sh](build.sh)
uses the fixed-size adjacent scan from the
[bulk reconstruction](../RE-001-node115-alt-l1map-bulk/README.md).
The model sorts by key, rejects equal neighbors, then shrinks a deque or
collects into a B-tree. Nested maps and String model drop behavior.
The types are layout hypotheses. In particular, matching a call to drop
a row says little about its internal fields.

Two independent builds with rustc 1.95.0, ThinLTO, 16 codegen units,
opt-level 3 and overflow checks agree on the [compiler bodies](bodies.bin)
and recorded metadata. The five constructors are relocation-qualified, zero fully
raw-equal. Of 2,605 bytes, 2,363 agree raw and all 2,333 outside the
68 four-byte PLT32 and GOTPCREL fields agree. [census.py](census.py)
pins the target of every direct call and both the slot and destination
of indirect calls. It rejects each shifted operand, a bit flip at every
unmasked position, and both one-byte extent errors. Including the visitor gives 2,921/3,226 raw and 2,886/2,886 outside 85 fields. The FDE check skips
the CIE delta, start and LSDA pointer. CFI and the compiler LSDA bytes
match. The shared crate tests cover invalid input, duplicates and 64/65.

## Reproduce

From the repository root with fresh build directories on Linux x86-64.
[Offline output](offline.log) includes versions and the unused import warning.
Only the synthetic tests run. Neither the probe nor the captured ELF runs.

```sh
p=research/work-items/RE-001-map-bulk-drop-3cb2d50
mkdir -p work
bash "$p/build.sh" i4f
bash "$p/build.sh" i4g
python3 -B "$p/census.py" work/i4f work/i4g
cargo +1.95.0 test --offline --locked -j4 --manifest-path work/i4f/model/Cargo.toml -p small_map --target-dir work/i4tests
objdump -d -Mintel --start-address=0x37aecb0 --stop-address=0x37aef1d artifacts/node/115/hl-node
readelf -rW artifacts/node/115/hl-node | grep 00000000064df508
objdump -d -Mintel --start-address=0x3cb6f00 --stop-address=0x3cb710b artifacts/node/115/hl-node
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Use `--write` on the comparator to regenerate records and bodies. For
registration from the prior tree, stage the packet, run
`python3 -B "$p/register.py"` then `make catalogue`.

## Open questions

The listed xrefs are positive witnesses. Indirect callers remain open.
The callee names follow the compiler and their identities remain unproved.
There are no vtable or literal operands in the five constructors. Whole-ELF
placement, CIE/personality and helper data remain open. Next compare the
drop glue at 0x3d86960 against the candidate row layout before using the
nested-map hypothesis for any payload reconstruction.

## Cross-check of the 20-byte key comparison

As a control, [keys.rs](keys.rs) uses the same fixed-window algorithm
with three already registered sequence visitors. This resolves the
[visitor packet's](../RE-001-map-seq-37b4e20/README.md) open key-width
question. The visitors alone permit multiple key layouts. The duplicate
loops at 0x3cbd569, 0x3cb8b89 and 0x3cc5139 compare exactly the first
16 and next four bytes of adjacent pairs with strides 40, 56 and 41.
[The probe](keys.py) rejects both an incorrect stride and a shifted tail
load at each site. These are checks on callees of the three visitors.
No new windows or ownership claims for those callees.

In two more builds a single set of models reproduces all three retained
visitors and the 41-byte reader at 0x3caa540, including its call to
0x37b4e20. The latter's callee at 0x3cc50f0 also matches outside seven
compiler fields (427/453 raw). The 40- and 56-byte builders give
424/450 and 415/441 raw with seven fields each. These controls reuse
the earlier matcher for relocation and FDE checks. The original Rust
key type and wire format remain unknown. The [log](keys.log) gives
body hashes, raw counts, lengths, field counts and resolved calls.

```sh
p=research/work-items/RE-001-map-bulk-drop-3cb2d50
bash "$p/build.sh" i4a keys.rs
bash "$p/build.sh" i4h keys.rs
python3 -B "$p/keys.py" work/i4a work/i4h | diff -u "$p/keys.log" -
```
