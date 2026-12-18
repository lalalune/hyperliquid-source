# RE-006 #3915 • What follows the recursive spot slab order row?

Orderbook, Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF VAs with exclusive ends. Base f69ed346ca with the adjacent
[trailing-price](../RE-006-i3915-trailing-price/) and
[trailing-text](../RE-006-i3915-trailing-text/) projections. MIT Rust.
One whole function compared. No gate change.

## Observations

* The removal path at 0x58e1af9 passes rsp+0xd0 as output and rsp+0x3a0
  as input to 0x58eb380 at 0x58e1b0c. It copies 168 bytes to rsp+0x4b0
  at 0x58e1b35. The [child lookup](../RE-006-i3915-children/) calls the
  same builder at 0x5944867 and copies 168 bytes at 0x5944877. Both
  memcpy calls use 0x64df508. Each copy excludes the final eight bytes.
* Scanning every E8 rel32 candidate in .text found four more calls.
  At 0x58e264c, 0x58ea315, 0x59087a8 and 0x5910508 the output
  addresses are respectively rsp+0xd0, +0x340, +0x240 and +0x240.
  All four pass that same address as the source of a 168-byte memcpy.
  The script decodes all six sites from their FDE starts and checks
  the pointers, lengths and GOT references. No R_X86_64_RELATIVE
  addend in .rela.dyn names this function. This leaves indirect
  dispatch, jumps and any later use of the extra word open.
* The builder saves the qword at slot +0xd8 via xmm0 at 0x58eb458
  and rsp+0xf0 at 0x58eb460. The reload at 0x58eb86e goes to output
  +0xa8 at 0x58eb876. There is no floating-point conversion. The
  [priority insertion](../RE-006-node115-priority-level-and-books/)
  tag check at 0x591192e and [level removal](../RE-006-node115-book-level-removal/)
  use the same two dwords. The Rust projection is optional priority
  following a 168-byte row. The original type name remains unknown.
* Input +0xe0 and +0xe8 feed separate current and original size
  conversions to output +0x68 and +0x88. Both suppress division on
  zero. Limit price at +0xb0 uses the difference of quote byte 73 and
  base byte 72. Subtraction underflow reaches 0x58eb911. The second
  size conversion can still take a token unwrap after the kind call.
* 0x58eb637 tests the low dword of the saved +0x68 kind. Below two,
  the builder allocates and writes N/A. Otherwise it writes Triggered.
  In both cases +0x91 and +0x80 in the output are zero. Position at
  +0x92 comes from input +0x10c. Kind naming via 0x64e5a58 at
  0x58eb6ff is separate. The model uses the eleven indices of the
  [kind dispatch](../RE-006-i3915-orderbook-ownership-kind-name/)
  at 0x7cf5b0, following src/exchange/src/spot_status.rs.
* Pointer and count at +0x58/+0x60 supply a qword range. With book,
  a copy of the 20-byte user at +0xf8 and metadata this reaches
  0x5b83370 at 0x58eb6e8. The child vector goes to row +0x30. Cleanup
  calls 0x5956600 at 0x58eb97f. Neither helper nor a twin receives
  additional coverage here.

## Comparison

[slab.rs](slab.rs) uses the trailing projection's allocator, spot
symbol and scaling logic. A plain u64 tail gave 1616 bytes. A typed
optional priority, bounded kind and borrowed symbol number produced a
1604-byte STT_FUNC matching the complete 0x58eb380..0x58eb9c4 FDE.
The Rust field and tuple choices are inferences. Only valid projected
records and compatible archive contracts are in scope.

Two fresh builds agree. [windows.json](windows.json) retains the 128
raw byte differences, all 39 ELF RELAs, dispatch destinations and unwind
records. [unplaced.bin](unplaced.bin) agrees in 1476/1604 bytes.
[bodies.bin](bodies.bin) agrees in 1604/1604 after S+A-P placement.
Zero raw-equal functions, one relocation-qualified, zero unmatched.
No masks. PC32, GOTPCREL and PLT32 use -4 except the last byte of
PURR/USDC at +4. The script validates literal bytes, GOT pointees,
direct destinations, PLT resolution and spot_meta.rs panic coordinates.
Destination assignments use #115 observations. The four panic references
bind by role to three Locations, with different source paths and lines.

The 32-byte CIE after placement and 68-byte LSDA agree. The object
FDE is 88 bytes versus 84 on target. After linking PC, CIE and LSDA,
bytes 4..84 agree. The length word and four extra trailing zero
DW_CFA_nop bytes are retained separately. Unwind execution, final link,
private source types, callee identity, entire metadata and other
callers are open. The internal children wrapper models a direct call,
with the collector compared in the children packet. No vtable reference
is needed by this body. Next compare the sibling trigger row 0x58ecac0.

## Reproduce

Linux x86-64 with Python 3.12.3, pyelftools 0.33 and Capstone 5.0.7.
Direct rustc 1.95.0 staticlib, edition 2024, PIC, opt-level 3, overflow
checks, ThinLTO, four codegen units and save-temps. No Cargo dependencies.
Only synthetic Rust tests execute. Tests substitute lookup, kind and
collection contracts, checking zero and nonzero amounts, invalid scales,
missing tokens, kinds 0/1/2/10, priority None/zero/max and field offsets.
[offline.log](offline.log) records 1723 rejected controls. Flip bit zero
at every byte, shift each binding by eight, change each kind or addend,
truncate the extent and remove the last RELA.

```sh
d=research/work-items/RE-006-i3915-slab-row
(cd "$d" && sha256sum -c MANIFEST.sha256)
rustc +1.95.0 --edition 2024 --test "$d/slab.rs" -o work/slab-row-test
work/slab-row-test
python3 "$d/compare_row.py" >work/slab-row.log
diff -u "$d/offline.log" work/slab-row.log
objdump -d -Mintel --start-address=0x58eb380 --stop-address=0x58eb9c4 artifacts/node/115/hl-node
```
