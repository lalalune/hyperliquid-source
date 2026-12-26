# RE-001 #11390 · The borrowed tuple formatter at 0x57d1630

Foundation / rust-core, Linux x86-64 node #115. ELF virtual addresses.
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference and source base `e558ef9e57044b574eaedf34351c5647cdc0fb97`.

The [owner survey](../RE-001-i11362-upper-va-owners-w2/) left an
anonymous vtable method open. The [consensus inventory](../RE-008-node115-consensus-owned-inventory/)
lists a registered Vec formatter at 0x5b3e880 as a caller. Which two
elements fit its row, and can the compiler account for both the compact
and indented output paths?

## Observations

The Vec formatter loads 0x64a1970 at 0x5b3e8d1, stores the current
element address at RSP+16 and advances 24 bytes at 0x5b3e8f5.
It passes that method table in RDX at 0x5b3e902. The table header is
0, 8, 8. A RELATIVE record at +24 points to **0x57d1630**. The
function dereferences its input at 0x57d1641 and forms a pointer to
the second field at +20. The first field is copied in four- and
sixteen-byte pieces. The sole 15-byte format template at 0x43b035
encodes `Validator({})`. Both paths call 0x5a2d200 on the second
field through a reference, at 0x57d1702 and 0x57d17ee.

The [independent Rust probe](pair.rs) takes a reference to a tuple
with this 20-byte field and the [NodeIp model](../RE-006-node115-transport-4of4-dec24-raw-equal-wave8/harness/base.rs).
It uses the [existing Display probe](../RE-001-node115-l1shared-high-subbuilder/address.rs)
for the first field. These MIT sources are compiled together. The
result supports a Validator and IPv4 tuple layout. It does not
establish the original type names, the list's business owner, address
contents or runtime output.

## Comparison

FDE 0xf93a80 spans [0x57d1630, 0x57d1839). The 521-byte Rust Debug
implementation has 465 bytes equal before placement and all 457
non-relocation bytes equal. CIE and CFA programs are identical.
Both sides lack an LSDA and personality. [object.json](object.json)
retains the compiler body, symbols, helper bytes and data definitions.
[The replay](replay.py) places all 16 displacements into the object,
using the destination minus the VA following the field. Every
placeholder is zero and every addend is −4. All **521/521** bytes
of [placed.bin](placed.bin) agree without masks. Only this method
is new. No helper, data, owner or gate change is claimed.

* Nine PC32 fields use the [shared punctuation pool](../RE-006-node115-csigner-pair-debug/context.py),
  the unique compiled format template and the [PadAdapter table](../RE-001-node115-foundation-hour/)
  at 0x64078f8. Its three absolute object relocations name write_str,
  write_char and write_fmt. Check the entire 48-byte table and all
  three linked method addresses.
* Five GOTPCREL fields use the unique .got slots for the 51-byte
  Display helper at 0x150d0c0, 448-byte fmt::write at 0x1680500
  and 630-byte PadAdapter::write_str at 0x1686bd0.
* Both PLT32 fields bind the same 296-byte NodeIp formatter, also
  referenced through 0x64a1668. The four rebuilt helpers match
  outside their own relocations. Their CIE and CFA programs are
  compared ignoring trailing zero padding. Nested callees and full
  helper placement are outside this comparison.

The addresses are informed by prior studies and the pinned image.
The replay does not copy target instruction bytes or use fields in
the target tuple body to calculate any source displacement. A probe
using `User({})` also matched outside relocations during exploration.
The template comparison rejects that label. Next trace who constructs
the Vec passed to the enclosing formatter.

## Reproduce

From repository root with the pinned node, Python 3.14.5, Capstone
5.0.7 and rustc 1.95.0 targeting x86_64-unknown-linux-gnu on macOS
arm64. ThinLTO, four codegen units for the tuple, v0 symbols,
opt-level 3 and overflow checks enabled. The linker is a no-op.
Neither node nor probe executes. Two clean builds reproduced the
three saved outputs. [offline.log](offline.log) includes every
binding and 521 rejected one-bit mutations. The tests also change all
16 addends independently, the format template, one vtable offset and
a helper instruction.

```sh
p=research/work-items/RE-001-i11390-validator-ip-debug
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
python3 -B "$p/replay.py"
python3 -B -m unittest discover -s tests -p test_validator_ip_debug_115.py
```

Initial capture uses `--write` with the replay script.
