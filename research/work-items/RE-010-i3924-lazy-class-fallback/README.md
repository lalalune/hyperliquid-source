# RE-010 #3924 · Default account class in both upper deployment gates

Action-dispatch, Linux x86-64 node #115. Static analysis of
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree d99a5fc8e4. All addresses are ELF VAs. No captured
execution. Only the independently built Rust tests run.

## Finding

A missing account selects **class 0**. The byte with value 2 is one
byte later. The earlier [class probe](../RE-010-node115-class-gate-52562e0/ext.rs)
uses C2 and excludes the static from comparison. Both C0 and C2 pass
this gate with either flag value. Comparing the gate alone cannot
distinguish them.

The [joint probe](dual.rs) uses one [row type](ext.rs) for both gates
and the initializer. It combines the class probe with the layout in
[open-order-row](../RE-004-node115-open-order-row/). In particular the
byte left unnamed there at +0x3c is the class read here. Field names,
the representation of +0x3d as Option<bool> and type ownership are
inferences. The observed bytes and constants below do not depend on
those names.

* At 0x55fba68 the router calls 0x52562e0 with the account map in the
  +0x14d8 layout. At 0x55fa998 it calls 0x52563e0 for +0x968. Each
  passes the map to 0x4ef4480. Both load 0x64e71a8, resolve the same
  static at 0x64fd9b0 and check its state at +64 **before** testing
  the lookup result. The file contains state 3. The fast path needs 0.
* The slow path passes the state, force flag 1, closure, vtable at
  0x64aa698 and Location at 0x64aa6c0 to the call through 0x64df9f0.
  The vtable has no destructor, size 8, alignment 8 and two separate
  method pointers. Both 93-byte methods take the closure's inner pointer,
  check the poison byte at +4 of the second argument and indirectly
  invoke the initializer through the first word of the lazy static.
  They copy four 16-byte chunks back on success. The vtable relocation
  order distinguishes the two slots even though their unplaced code is
  identical. Both Locations use the 76-byte once.rs path at 0x44e31f,
  line 219, columns 20 and 49 respectively. The second Location is at
  0x64aa750 on the empty closure path.
* The initializer writes 0xf6401a at +0x30 and the little-endian word
  0x0200 at +0x3c. Byte +0x3e is zero. No value is inferred for the
  unwritten final padding byte. The recording gate's fallback load at
  0x5256381 reads the **low** byte of this word. The hit load at
  0x5256331 reads the same offset. The other gate repeats these loads
  0x100 bytes later. Class 4 requires +0x7b8. Otherwise +0x7b9 or
  class below 3 suffices. Rejection writes error 0x185 and tag 15.

## Compiled evidence

| FDE, end exclusive | Linked raw | Outside unresolved fields | Object unwind |
| --- | ---: | ---: | --- |
| 0x3d1e770..0x3d1e79b | 43/43 | 43/43 | CFA padding differs |
| 0x52562e0..0x52563d8 | 238/248 | 236/236 | equal |
| 0x52563e0..0x52564d8 | 238/248 | 236/236 | equal |
| 0x4ef4480..0x4ef4555 | 202/213 | 197/197 | equal |
| 0x5613900..0x561395d | 88/93 | 85/85 | equal |
| 0x561fc40..0x561fc9d | 89/93 | 85/85 | equal |

One raw-equal body and five relocation-qualified, 898/938 raw and
882/882 outside fourteen four-byte fields. The six FDEs already have
windows across fees, action-dispatch, IndexMap and foundation. This is a joint
comparison, with no new registration or gate change. The shared static,
methods and table count once. See [records.json](records.json) for raw
text, data, offsets, relocation kinds and linked and target destinations.

[layout.ld](layout.ld) gives the section bases and orders the gates by
their account offsets. Placement is conditional. The second gate follows
eight bytes of 0xcc alignment. All 244 compared data bytes agree, covering
the 40-byte vtable, two 24-byte Locations, 8-byte GOT entry, 72-byte
static and 76 path bytes. Raw pointer cells are zero. All six
R_X86_64_RELATIVE entries agree separately by position and addend,
including the initializer and both methods. The linker emits both
pointers to once.rs and shares the table and static between calls.

Both gate calls reach the compiled IndexMap::get with no residual bytes
in their call operands. This lookup handles empty and singleton maps
before hashing. It compares the singleton key at +72 and returns the
value at +8 in a 96-byte entry. The [typed lookup](../RE-002-node115-indexmap-key-link/)
probe supplies the additional map operations that keep hash and find
outlined. A preliminary wrapped get compiled to a five-byte jump to a
490-byte method. Calling IndexMap directly with the additional operations
visible gives the 213-byte method. Its hash, find, bounds Location and
panic call remain external. Check the two helper destinations at
0x4ef4560 and 0x4eff000, map.rs line 762 column 26 at 0x649e918 and
the bounds slot 0x64df620. Only the path suffix is compared for map.rs.

Three fields per gate remain external to this result. The from_args
and finish calls use stand-ins, bound separately to the earlier
[wrapper](../RE-010-node115-class-gated-wrappers/) destinations. Once::call
and both panic calls per method use import slots in the small link and
resolved node slots in #115. The compiler objects supply the CIE and CFA
comparison via tools/unwind_compare_115.py. The link discards .eh_frame.
No transitive helper closure, actual initialization under contention,
panic behavior, full hash equivalence, downstream result, complete
type layout or component identity is inferred. Next compare the hash
at 0x4ef4560 in this build. Its 355-byte candidate falls short of the
363-byte target. The payload and shared helper layout need further work.

## Reproduce

From the repository root on Linux x86-64, use Python 3.12.3,
pyelftools 0.33, binutils 2.42, rustc 1.95.0 (59807616e) and bundled
rust-lld. The [driver](verify.py) uses the existing
[locked build](../RE-004-node115-open-order-row/Cargo.lock) of IndexMap
2.10.0 with CARGO_PROFILE_RELEASE_LTO=thin. It builds the
row rlib and consumer with Rust 2021, opt-level 3, overflow checks,
16 codegen units and ThinLTO. It retains object files in temporary
directories during the run. The script records the complete arguments.
The two builds must agree. Each runs three tests including 96 combinations
of layout, empty or populated starting map, missing or present class and flags. Each rejects a single-bit
mutation at every one of 1,190 text, padding and data byte positions.
Swapping vtable slots changes the relocation map. A third build changes
only the default class to C2. Both linked gate bodies remain identical
but initializer byte +36 changes from 0 to 2. See [offline.log](offline.log).

```sh
p=research/work-items/RE-010-i3924-lazy-class-fallback
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-004-node115-open-order-row/Cargo.toml
python3 -B "$p/verify.py" | cmp - "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
make verify catalogue-check
```
