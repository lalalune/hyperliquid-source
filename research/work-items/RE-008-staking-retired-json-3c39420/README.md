# RE-008 #3928 · RetiredSigner pretty JSON at 0x3c39420

Staking. Linux x86-64 hl-node #115, artifacts/node/115/hl-node,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference dd2f2e06a8 plus this lane's row208 comparison helpers. Static ELF
analysis and independent Rust builds. All ranges use ELF VAs, end exclusive.

## Attribution and observations

The [staking inventory](../RE-008-node115-staking-mapped-inventory/inventory.tsv)
lists this as an unregistered CGU neighbor. FDE 0xe53268, CIE 0xca6ed8,
covers 0x3c39420..0x3c39722. In the registered JSON sequence specialization
0x460bd20..0x460c47e the block at 0x460c100 loads the row from RSP+0x60
and serializer from RSP+8, calls this FDE at 0x460c10d, then tests RAX.
The E8/E9 destination scan found this one direct call. Indirect calls remain possible.

* At 0x3c3945e the function writes an opening brace. At 0x3c39474
  and 0x3c394fb the RIP references select validator (9 bytes at 0x7bbe92)
  and last_epoch_round (16 bytes at 0x454310). Both calls go to 0x4713ba0.
* The stores at 0x3c394b6 and 0x3c3953a write 3a 20. At 0x3c39492 the
  source pointer advances by eight. At 0x3c394e8 the writer passes 20
  bytes and a zeroed 42-byte scratch buffer to 0x3ee7590. At 0x3c3954c
  the unshifted qword goes to 0x4504e20. The parent resumes without a
  result check after this decimal write.

**Inference.** The names, source offsets and sizes agree with the MessagePack
RetiredSigner at [0x3c392f0](../RE-008-node115-whole-staking-proof/).
Pretty JSON uses the same two fields. This evidence establishes serialization
order and the compiled layout. It leaves the original type names and the
policy for expiring a retired signer open.

## Comparison

| Function | Extent | Raw agreement | Four-byte fields | Placed agreement |
| --- | --- | ---: | ---: | ---: |
| RetiredSigner | 0x3c39420..0x3c39722 | 700 | 20 | 770 / 770 |
| decimal | 0x4504e20..0x4504fd2 | 398 | 9 | 434 / 434 |
| reserve | 0x43bd910..0x43bd99e | 130 | 3 | 142 / 142 |

Only RetiredSigner enters fp-staking. The two matching helpers already
have windows. bodies.bin is the unmodified compiler section. census.json
keeps each RELA symbol and operand, both streams, CFI, data and controls.
Placement computes S+A-P with addend -4 for PC32 and PLT32 and the slot
VA for GOTPCREL. The verifier checks the four RELATIVE panic/error slots
and the memcpy GLOB_DAT import. The three CIEs and FDE programs agree
after checking links and allowing four trailing CFI nops on the reserve
object. None has LSDA. No vtable reference appears among these fields.

Only one of 26 same-size FDEs matches the root outside the 80 operand
bytes. Every body byte is flipped separately, each destination shifted
by one, and truncation and shifted starts rejected. A fallible decimal
writer keeps the 770-byte extent but tests the result and changes 105
non-field bytes starting at +308. The independent bounds test checks
the 32-byte layout, zero, all-ones and increasing addresses, eight u64
values through MAX and five output capacities (120 combinations).

## Reproduce

Linux x86-64, Python 3.12, pyelftools 0.33, rustc 1.95.0 (59807616e).
build.sh uses the locked [action serializer harness](../RE-010-i3912-action-serializers-rmp0814/harness/)
and its licensed hex implementation. Cargo.lock SHA-256
`f17b5f422a7f375a1df4103ab8d36f2288fc09847639c4483c27530ae64caa4a`.
The [pretty address profile](../RE-005-i3912-pretty-address/profile.py) specializes
a disposable copy of serde_json 1.0.154 for borrowed writers. decimal.py
outlines the built-in decimal formatter following the [cash profile](../RE-005-i3912-pretty-cash/profile.py).
Only the Vec specialization assumes infallible writes. It is unsuitable
for a writer that can return I/O errors. The probe uses serde 1.0.229,
ThinLTO, 16 CGUs, overflow checks and inline threshold 250. Only the
independently authored bounds program runs. The comparison saves objects
before linking. Use a fresh output path. Append --write to the census
command to regenerate the body and JSON.

~~~sh
p=research/work-items/RE-008-staking-retired-json-3c39420
elf=artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x460c100 --stop-address=0x460c115 "$elf"
objdump -d -Mintel --start-address=0x3c39420 --stop-address=0x3c39722 "$elf"
bash "$p/build.sh" work/retired-pretty
python3 -B "$p/census.py" work/retired-pretty >work/retired-pretty.log
cmp "$p/offline.log" work/retired-pretty.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
~~~

## Limits

This build's key writer is 377 versus 520 bytes and address helper
84 versus 260. Both destinations already have separate dependency windows.
The 200-byte digit table and literal bytes match. The panic Location records
retain different path lengths. The staged serde_json lines are 667, 2025 and
2035 versus 664, 2022 and 2032. Both itoa records use line 224.
The placed operands point at the target records without claiming a data match.
The caller, transitive dependencies, linked layout and whole-component
identity remain outside this comparison. No gate change.
