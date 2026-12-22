# RE-005 #3912 · Length and I/O errors in the 0x4e2f7a0 extension visitor

Action-wire, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Companion to [the extension reader](../RE-005-ext-reader-4e2f7a0/).
Source reference 9a1f0124fd. No new windows or gate credit.

## Length failure at 0x4e333d0

The extension visitor at [0x4e2f7a0, 0x4e2f943) calls the same
[0x4e333d0, 0x4e33478) FDE twice, through fields +225 and +357.
All coordinates are ELF VAs. The original local helper used the visitor
as serde's Expected and compiled to 20 bytes. The target loads 32 as
a usize at 0x459340 and the format template at 0x4307bb. The template
encodes the eight-byte prefix `exactly ` and six-byte suffix ` bytes`.
The resulting expectation is **exactly 32 bytes**. The actual length
is the loop index for early exhaustion or 33 for an extra element.
The two inputs to invalid_length have different roles.

[The probe](build.sh) changes this argument in a scratch copy of the Rust source.
This follows the input pattern in the licensed repository copy of
alloy-primitives 1.7.3, src/node115-db/vendor/alloy-primitives-1.7.3/src/bits/serde.rs.
It does not identify a unique crate version. The existing witness
in RE-002-i3929-ruint-serde-census uses 1.6.1. Both clean builds
preserve the original 419-byte visitor and now also reproduce the
168-byte error helper with 132 raw and all 132 non-relocation bytes
equal. Its function body hash agrees with the existing registered helper.
The original 20-byte mismatch remains in the parent packet.

The [replay](replay.py) checks nine four-byte PC32, PLT32 and GOTPCREL
fields with addend -4. This includes the data at 0x649d5d0, a vtable
with size 16, alignment 8 and a formatter at +24. The formatter
0x5c4f180 matches all 23 bytes raw. The 93-byte invalid_length at
0x47d2d20 matches 79 raw and all 77 fixed bytes. The [log](offline.log)
records the length helper operands and differences, 10 equal helper CFI rows and
the raw-equal 20-byte LSDA with three sites. Both one-byte length
changes and one mutation at each byte of each main body fail.

## I/O error cleanup at 0x4e509c0

The visitor references this drop through the displacement at +309.
The Result drop at 0x4e4dcb0 also reaches it. With default cold inlining
the rebuilt drop has 173 bytes and an outlined Box::drop at field +145.
Passing `-Cllvm-args=-inline-cold-callsite-threshold=60` to the final
crate inlines that cleanup. This is an experimental compilation setting.
The original command line is unknown.

In [0x4e509c0, 0x4e50a91), only low tag 1 reaches the heap path.
It subtracts one from the tagged pointer and reads the data pointer
and vtable. The indirect call at +65 invokes a non-null destructor.
Both normal and exceptional exits use the vtable size and alignment at
+8 and +16, skip the inner free on zero size, and free the outer
24-byte allocation. Four GOTPCREL fields at +107, +134, +181 and +197
reach 0x64df4a0, whose dynamic relocation gives 0x635de30. The last
PLT32 field at +205 reaches _Unwind_Resume at 0x63f0a50. All five
have width four and addend -4. All 18 CFI rows and the two-site,
16-byte LSDA agree.

## Rebuilding the caller at 0x47aaa80

The [newtype adapter comparison](../RE-005-i3912-action-wire-ownership-evm-newtype/)
matched the 608-byte caller but had an 829-byte extension callee.
The parent reader packet exposes a typed function pointer inside
deserialize_any. With the length change and cold threshold above,
that exposure gives a 628-byte caller. To reproduce this negative,
omit both FixedVisitor sed edits and the retain.rs block in build.sh,
then pass `both` in place of `drop` on the last line.

Here the harness retains the same visitor pointer from main via a
generic function added to a scratch copy of rmp-serde. Moving the
visitor type to module scope makes it nameable there. This removes
the extra pointer use from the caller. In both builds the caller at
[0x47aaa80, 0x47aace0) now has a PLT32 field at +528 for the exact
419-byte local visitor. The replay checks the complete 18-entry switch
at 0x7e7b6c and both references to the EOF object at 0x6497718.

The other PLT32 field at +54 names any_inner. Its local body is 1983
bytes against 2058 at 0x4a683a0. The selector and displacement are
consistent with the call role. The normal path remains unmatched,
outside the ten aligned rows below. In particular, placement of
that operand does not establish equivalent payload validation.

## Comparison and limits

| Complete FDE | Length | Raw equal | Fixed equal / fixed | Fields |
| --- | ---: | ---: | ---: | ---: |
| 0x4e2f7a0 | 419 | 385 | 379 / 379 | 10 |
| 0x4e333d0 | 168 | 132 | 132 / 132 | 9 |
| 0x4e509c0 | 209 | 189 | 189 / 189 | 5 |
| 0x47d2d20 | 93 | 79 | 77 / 77 | 4 |
| 0x1689420 | 266 | 258 | 258 / 258 | 2 |
| 0x57a6f70 | 16 | 16 | 16 / 16 | 0 |
| 0x4892290 | 154 | 138 | 138 / 138 | 4 |
| 0x58732b0 | 115 | 97 | 95 / 95 | 5 |
| 0x59427f0 | 25 | 22 | 21 / 21 | 1 |
| 0x47aaa80 | 608 | 590 | 588 / 588 | 5 |

Rows four through seven follow invalid_length in the same build. The
template at 0x44a7ff gives `invalid length {}, expected {}`.
Both usize arguments use 0x1689420 through the same slot. The replay
checks the full 00 through 99 digit table at 0x46ea12. The 16-byte
Display adapter loads the method at offset 24 of the Expected vtable.
The rmp-serde custom constructor at 0x4892290 uses format_inner through
the same slot as the length helper. The replay binds the additional
malloc, memcpy, handle_error and pad_integral references. These are
supporting observations for the reader, including helper calls beyond
the assigned range. No other component's records change.

Rows eight and nine follow the payload error. At 0x47d01f0 the
signed-tag error uses the template at 0x446a6b (`invalid value`).
Its payload call at displacement +170 reaches 0x58732b0, which uses
0x44f07a (`invalid type`). Both errors expect a u8. The two different
vtable addresses 0x6497948 and 0x64b3590 have zero size, alignment
one, and the same formatter at +24. The replay follows the object
symbols across compilation units to check the second template and
the two bytes `u8` at 0x94517e. See the [phase analysis](../RE-005-i3912-action-wire-ownership-ext-sequence/)
for why these paths need separate treatment.

Across the ten rows, one body matches raw and nine qualify only after
relocation. Both builds match 1906/2073 bytes before placement and
1893/1893 fixed bytes. Evaluating the 45 compiler relocations with
known destination VAs gives 2073/2073. This depends on observed layout.
All ten reject truncation, extension and one low-bit
flip at each byte, including the displacements. The replay also checks
the visitor's switch, the 12 nested operands from the parent packet,
and the local extension reader, Result drop and panic helper. No
additional credit for any of these previously compared extents.
The run does not resolve the runtime error vtables, allocator internals
or the full formatter and error construction paths. Next compare the marker
branches in any_inner at 0x4a683a0 with this same build.

## Reproduce

From the checkout root on Linux x86-64, the parent packet's locked
rustc 1.95.0 ThinLTO configuration, Python 3.12, Capstone 5.0.7,
pyelftools 0.33 and GNU readelf 2.42. Static only.

```bash
set -eu
export CARGO_BUILD_JOBS=5
p=research/work-items/RE-005-ext-length-4e333d0
for tag in a b; do bash "$p/build.sh" "work/len87$tag"; done
bash "$p/build.sh" work/len87control control
python3 -B "$p/replay.py" work/len87{a,b,control} >work/len87.log
diff -u "$p/offline.log" work/len87.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
