# RE-006 #3915 • What condition does a mapped trailing order publish?

Orderbook, Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
ELF VAs, exclusive ends. Base b462817d9f plus the
[child collector](../RE-006-i3915-children/) increment (local a60bdb1ec8).
The verifier pins that packet's frame routines and the
[spot metadata implementation](../RE-004-i3908-b5-prices-at-precision/harness/l1/src/meta.rs).
One additional orderbook window. No gate change.

## Observations

The child callback calls 0x58eeb20 at 0x5944849. The builder delegates
tag 2 to 0x58ecac0 at 0x58eeb50. On the other route, 0x58eedde..0x58eedf1
passes a stack destination at +0x78, the 216-byte value, book field
+0x110 and the metadata pointer to 0x5a20e80. At 0x58ef0fb..0x58ef110
the builder publishes the resulting 24 bytes at row +0x18. The builder
itself remains open.

[Prior location evidence](../RE-001-node115-loc-edge-5a21402/) identifies
inlined spot metadata access. The surrounding body formats a condition.
The final template at 0x44f673 is 39 bytes. Its three arguments at
0x5a212d7..0x5a2131d are activation, retracement and best, in that order.
Best is computed *before* retracement. These names come from the literals.
The projection of the input as a trailing order is an inference.

| Input | Evidence in 0x5a20e80..0x5a2150b |
|---|---|
| +0xb2 byte | 0x5a20ea8 selects above when nonzero and below otherwise |
| +0xc8 qword | Zero takes 0x5a211ce and builds immediate, otherwise direction and scaled price separated by a space |
| +0xd0 qword | Zero takes 0x5a21224 and builds waiting, otherwise decimal price |
| +0xb8 dword and +0xc0 qword | At 0x5a210c2 and 0x5a21264 only mode 1 uses a scaled price. Otherwise 0x5a21294 divides the unsigned value converted to f64 by 100000, multiplies by 100 and appends % |

Each scaled value uses a 32-byte pair at the supplied index. The second
token's byte +0x49 minus the first token's +0x48 indexes 256 doubles
starting at 0x91b7c0. Token stride is 344. Pair indexing, token unwrap
and checked subtraction each have a distinct panic path. Absent prices
and percentage mode together bypass metadata access. The caller's later
byte test at 0x58eee0b concerns the computed trigger price. The formatter
compares a dword. The synthetic mode 257 test distinguishes these widths
without claiming it is a valid protocol value.

## Implementation and comparison

[trailing.rs](trailing.rs) uses the child packet's allocator contract,
a projection of the 216-byte value, and a recursively multiplied scale
table. [amount.rs](amount.rs) supplies a Display adapter via a separate
rlib. Plain f64 with a two-variant tag and a non-LTO object gave 1711
bytes and a byte test. A PIE ThinLTO trial with a dword mode, Display
adapter and format! for percentage gave 1697 bytes, including an extra
String copy and direct adapter references. PIC for the consumer and
fmt::format for percentage reproduce the complete extent. These are
sufficient settings, with no claim about original package boundaries.

[compare.py](compare.py) builds twice in fresh directories, reads the
post-ThinLTO ELF objects and checks complete STT_FUNC sections against
unique FDE extents. It checks zero four-byte PC32, PLT32 and GOTPCREL
fields and applies S+A-P with addend -4. The binding hypotheses come
from target disassembly. Function symbol roles, GOT pointees, imported
memcpy, unwind stub, literals and vtable links are checked separately.
No residual mask. [windows.json](windows.json) gives the role, symbol,
offset and placement for every field, raw differences, frames, LSDA,
metadata and offsets into unplaced.bin and bodies.bin. Only symbol
hashes are shortened for display.

* The registered formatter has 1442/1675 equal object bytes, 70 RELAs
  and 1675/1675 equal placed bytes. Zero raw-equal functions, one
  relocation-qualified, zero unmatched in the registered set. The
  68-byte FDE, linked CIE and 108-byte LSDA match.
* Eleven supporting comparisons are excluded from registration and
  credit. Together with the formatter, 2316/2607 raw bytes agree,
  86 RELAs place, and all 2607 bytes and 452 FDE bytes agree. The
  51-byte numeric adapter at 0x44e5c20 delegates via 0x64e0a78 to
  0x1688740 and uses the default placeholder. The str and String
  adapters at 0x5616320 and 0x59dbfb0 both tail-call 0x167fa70.
* The 48-byte String writer vtable at 0x64b80b8 resolves drop, write_str,
  write_char and write_fmt to 0x5a4b8d0, 0x59dbf00, 0x59dbdf0 and
  0x4f2cdb0. The last method references a second table at 0x649f870
  with twins at 0x4f32a80, 0x4eff4e0 and 0x4eff3d0 and the same
  write_fmt. Each method comes from the object defining its own table
  or from its resolved external definition. The 32-byte error Debug
  table at 0x64b8358 points to 0x59dbc20. All nine object pointer
  relocations and corresponding target RELATIVE addends agree.
* 2216 literal bytes agree including the entire scale table. The alloc
  string panic location agrees. Three metadata Locations are bound by
  role only. Their source and target coordinates differ as recorded
  in windows.json. No data identity for those records.
* 2927 checks reject single-bit changes at every object byte, shifted
  bindings, wrong relocation kinds/addends, missing fields, truncation,
  frame shifts and LSDA mutation. Nine additional slot shifts fail.
  Five Rust tests exercise offsets, independent sentinels, rounding,
  precision limits, invalid indices and decimal underflow.

## Reproduce

From the repository root on Linux x86-64 with Python 3.12.3, Capstone
5.0.7, pyelftools 0.33 and rustc 1.95.0 (LLVM 22.1.2). The verifier
uses direct rustc, edition 2024, opt-level 3, overflow checks, PIE
rlib and PIC staticlib, ThinLTO, four codegen units and save-temps.
No external Cargo dependency. Only independent Rust tests execute.
See [offline.log](offline.log). To regenerate, use --write --register
and make catalogue, then refresh the local manifest.

```sh
d=research/work-items/RE-006-i3915-trailing-text
(cd "$d" && sha256sum -c MANIFEST.sha256)
rustc +1.95.0 --edition 2024 -Coverflow-checks=yes --test "$d/trailing.rs" -o work/trailing-test
work/trailing-test
python3 "$d/compare.py" >work/trailing.log
diff -u "$d/offline.log" work/trailing.log
objdump -d -Mintel --start-address=0x5a20e80 --stop-address=0x5a2150b artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x58eeb20 --stop-address=0x58ef281 artifacts/node/115/hl-node
```

## Limits and next step

No claim for the complete caller, runtime behavior, dependency versions,
allocator, reserve, core formatting, panic or resume bodies, all call
sites, final linking or whole-component identity. Next compare the
caller's best-price adjustment at 0x58eedf1..0x58ef06c, including its
rounding and overflow branches, against independent Rust.
