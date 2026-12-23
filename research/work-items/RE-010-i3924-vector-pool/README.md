# RE-010 #3924 · Linking the seven vectors read at 0x4200a50

Action-dispatch, Linux x86-64 node #115. ELF virtual addresses in
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree a0f53f7ce5. Static comparison of independently written
MIT Rust. No execution of the capture or linked image.

## Evidence

Can one link reproduce all 30 arms of the enumerator including their
vector displacements? The [range packet](../RE-010-i3924-range-endpoints/)
reproduced 1,834/1,890 bytes across four adjacent FDEs with a compact
GOT starting at the enumerator slot. Here the compact GOT ends with the
memcmp import. The two columns below use this same GOT. The only layout
change between them is the placement of seven 16-byte constants.

| #115 FDE, end exclusive | Compact pool raw | Split pool raw | Equal outside residual fields |
| --- | ---: | ---: | ---: |
| 0x4200710..0x42009c2 | 687/690 | 687/690 | 686/686 |
| 0x42009d0..0x4200a4e | 123/126 | 123/126 | 122/122 |
| 0x4200a50..0x4200d89 | 805/825 | 825/825 | 825/825 |
| 0x4200d90..0x4200e89 | 249/249 | 249/249 | 249/249 |
| Combined | 1,864/1,890 | 1,884/1,890 | 1,882/1,882 |

The external call at 0x2c2093a resolves via 0x64e7a98 to the first
function. Three calls at 0x28ce4cd, 0x538da56 and 0x5398876 reach
the second. The two loops load their common enumerator through the
unique RELATIVE slot for 0x4200a50. The first reader ends with a direct
tail jump at 0x42009bd to the range predicate. Symbols, FDE extents
and the intervening 14, 2 and 7 bytes of alignment agree.

## Implementation and comparison

[verify.py](verify.py) builds the range packet's joint.rs with its
range.rs, fixed_range.rs and lookup.rs from the fixed range packet,
and [enumeration.rs](enumeration.rs) with the component's keys.rs
and lookup.rs. The lookup in the enumeration object makes the leaf
FDE an interior record before garbage collection. Its three CFA padding
bytes now agree with #115. Compiling keys.rs alone previously gave
seven. This explains a sufficient condition for the observed padding.
The unplaced 825-byte symbol has the same SHA-256 as special_keys in
[the registered comparison](../RE-010-node115-special-addresses/records.json).
The original codegen unit layout remains unknown.

[The prior locator](../RE-010-i3924-linked-special-addresses/verify.py)
uses two table cells, a contiguous 440-byte block of 22 compiled low
keys and the unique tightest aligned group of seven compiled vectors.
It does not read the compared functions' operand values to choose the
addresses. The group spans 0x450d20..0x4543d0. In particular the
0x55 and 0x33 vectors occur at 23 and 43 aligned positions in rodata.
The grouping is a placement inference tested against all seven loads.

LLD would merge the seven constants into a single compact input section.
To give them independent placement, the second build path adds only
section and alignment directives before the seven constant labels in
rustc's assembler output. LLVM MC assembles the file without relocation
relaxation. Before linking, compare the code, concatenated constants,
tables and unwind sections byte for byte to the original rustc object.
Check every relocation's offset, type, addend and target, mapping each
pool label at 16*i to section i at offset zero. No instruction, constant,
relocation operand or table word is supplied from the target. Moving
the 0x55 vector back by 16 bytes in a control link changes only the
displacement at 0x4200d37 by -16.

The two jump tables at 0x7c7548 and 0x7c75c0 agree in all 36 signed
PC32 cells and resolve to distinct instruction boundaries within each
function. All 696 selected data bytes agree. The 47 text fields include
three table references, 22 low keys, seven vectors, the tail jump,
12 memcmp references and two enumerator loads. The only residuals are
GOTPCREL fields at 0x4200726 and 0x42009e8. Each differs in three of
four bytes. The compact link puts the enumerator at slot 0x64dfb48,
adjacent to memcmp at 0x64dfb50. The target uses 0x64e7140 for the
enumerator. Both slots resolve to the same compiled function VA.
Each residual is checked as a signed displacement to its respective
slot. No other text masks.

The 24-byte CIE and all four frame programs agree including padding.
Of 196 FDE bytes, 164 match outside the four CIE pointers and four PC
begin fields, each independently resolved in both images. The target
FDE order follows text order. The small link puts the enumerator first,
then the fixed selector, first reader and range predicate. There is no
LSDA, personality or vtable here. Absolute unwind layout, global GOT,
dynamic loading, memcmp implementation and other callers remain open.
These are existing windows. No new registration or gate change.

## Reproduce

Linux x86-64, Python 3.12, pyelftools 0.33, Capstone 5.0.7, rustc 1.95.0
(59807616e), bundled rust-lld and llvm-mc 18.1.3. Rust 2021, opt-level 3,
overflow checks, one codegen unit and LTO off. No Cargo dependencies.
Exact invocations in build, link and the prior locator. Run from root.

```sh
p=research/work-items/RE-010-i3924-vector-pool
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py" | cmp - "$p/offline.log"
python3 -B -m unittest tests.test_action_dispatch_fixed_range_115 tests.test_action_dispatch_special_addresses_115
make verify catalogue-check
```

[records.json](records.json) stores both linked bodies, original target
bytes, raw frame records, slot predictions, layout, input hashes and
control. Two fresh builds agree and reject 2,797 single-byte mutations
each across code, gaps, selected data, CIE and the fixed FDE bytes.
[offline.log](offline.log) retains the result. Next determine which
other Rust readers and imports occupy the intervening GOT slots.

## Sparse GOT and absolute unwind comparison

[sparse.py](sparse.py) takes the original rustc relocatable objects from
the same build, without the assembler split. Can both slot references and
all four absolute frame locations be recovered together?

| Address | Compact GOT with split vectors | Sparse placement | Raw FDE |
| --- | ---: | ---: | ---: |
| 0x4200710 | 687/690 | 690/690 | 76/76 at 0xe88bf4 |
| 0x42009d0 | 123/126 | 126/126 | 56/56 at 0xe88c40 |
| 0x4200a50 | 825/825 | 825/825 | 20/20 at 0xe88c78 |
| 0x4200d90 | 249/249 | 249/249 | 44/44 at 0xe88c8c |

The sparse comparison resolves the 47 code and 36 table RELA entries
directly from the compiler sections. For each field the signed 32-bit
value is the selected address plus the original addend minus the field
VA. The PLT32 tail is local. GOTPCREL uses the unique RELATIVE slot
for the aligned enumerator function and the unique GLOB_DAT slot for
memcmp. There are no dummy imports. The data locator and outside callers
are the same as above. The same calculation at the compact probe layout
must reproduce LLD's four functions and two tables byte for byte before
the sparse result is compared to the target.

The predecessor 0x4200690 has its header entry at 0xc32494. Its FDE
at 0xe88bd4 ends at 0xe88bf4 and refers back to the CIE at 0xca6ed8.
The layout hypothesis is that the next four records share the CIE
and follow text order without gaps. Select them by the PC32 links
in each object's .rela.eh_frame, preserve the compiler's lengths and
CFA bytes, and compute the CIE distance and relative PC start at each
new location. Encode the four header pairs relative to 0xb9ea40.
The successor entry for 0x4200e90 checks the predicted end 0xe88cb8.
Neither the four target FDEs nor their index pairs supply layout inputs.

Two builds each compare 1,890 code bytes, 696 data bytes, 24 CIE bytes,
196 FDE bytes and 32 header bytes at 0xc3249c via file-backed PT_LOAD
mappings. All 2,838 bytes agree without masks and each single-byte
mutation is detected. Moving either slot by eight changes only its two
or twelve references. Moving the FDE run by four changes every CIE
distance, PC reference and header frame offset with the predicted sign.

[sparse.json](sparse.json) preserves the exact equal slices, operand
records (VA, type, symbol, value, addend, resolved address), positions
and controls. [sparse.log](sparse.log) records the run. Reproduce from
root with the same environment as above.

```sh
p=research/work-items/RE-010-i3924-vector-pool
python3 -B "$p/sparse.py" | cmp - "$p/sparse.log"
```

This is an object relocation comparison under a partial layout. The
ordinary LLD result above retains its two residual fields. No claim is
made for the intervening GOT entries, the complete linked ELF, global
unwind ordering or the runtime implementation of memcmp. The four
intervals are counted once. Next trace the other readers of this group.
