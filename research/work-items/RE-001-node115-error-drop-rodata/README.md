# RE-001 #3929 · Shared error cleanup in node #115

Foundation and action-wire, Linux x86-64 ELF, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source model at 384836c2c7. Can the negative control in the
[vault cleanup packet](../RE-001-i3925-vaults-error-drop/) account for
a second family of switch tables?

## Evidence

Yes. Taking the I/O destructor's address in the same codegen unit
reproduces the registered compiler bodies at seven foundation rust-core
windows. Omitting it with the model's `control` feature reproduces the
[action-wire instance](../RE-005-node115-error-drop-glue/) and
[twelve siblings](../RE-010-node115-error-drop-copies/).
Both produce 842 bytes of code and 900 bytes of PC32 data per instance.

The unlinked code differs at +300, +301, +381, +382 and +449.
At 0x2c94f00 +299 the code adds 0x18 to RDI (`48 83 c7 18`).
At 0x189d310 +299 it loads the qword from that offset (`48 8b 7f 18`).
The other two sites similarly distinguish an address from the value.
The observed difference is consistent with I/O argument promotion.
We do not infer which source constraint caused it.

| Consumer form | .rodata input VAs |
| --- | --- |
| Address | 0x60b06c, 0x6590f0, 0x7bca70, 0x7c7828, 0x7d860c, 0x927efc, 0x938fb4 |
| Value | 0x4b0208, 0x5ecb38, 0x5fd5d0, 0x79b9c0, 0x79e394, 0x7b89d8, 0x7bda30, 0x7cfc80, 0x7f5ff8, 0x918efc, 0x91d53c, 0x923818, 0x935408 |

All twenty placements have **the same 225 local destinations in order**,
with 15 distinct instruction offsets. All twenty linked sections differ.
The LEAs at +29, +80, +364 and +426 reference offsets 0, 624, 872 and
728. In data order the four tables hold 156, 26, 36 and 7 words.
For example `59 9f 68 02` at 0x60b06c and `cd d1 3e 01` at 0x4b0208
both reach consumer +197. The final word at 0x60b3ec is `b6 9c 68 02`.
Adding it to 0x60b3d4 reaches 0x2c9508a, consumer +394.

[Records](records.json) give all ELF VAs, lengths, symbols, code
hashes and raw LEA bytes. Here data VAs equal file offsets.
[Linked data](linked.bin) follows increasing VA order.

## Comparison and controls

[Replay](drops.py) verifies both binary and hex compiler inputs against
every registered code hash and uses the [decoder comparator](../RE-001-node115-decoder-switch-rodata/tables.py).
It requires exact FDE and compiled symbol extents. Only zero four-byte
code operands of relocation kinds 2, 4, 9, 41 and 42 may differ.
All four PC32 references must give one aligned section VA. Each zero
word has its own PC32 relocation to the code section. Its value is
the consumer VA plus symbol offset and addend minus cell VA. Add
the signed word to the current subtable VA and check the destination
with Capstone and GNU objdump.

All 4,500 cells match without masks. The 18 additional copies within
the two groups reject reuse of all 4,050 words at the first placement.
Both four-byte shifts and first, middle and last one-bit flips fail
for each input. See [offline log](offline.log). These 18,000 disjoint
bytes include 6,300 foundation bytes. The prior code packets already
examined case destinations. This comparison adds complete linked input
sections and the cross-model check. No code, callee, unwind, independent
layout or gate credit. Placeholder variants remain unresolved. Next
check whether other destructor families also preserve local destinations
under argument promotion.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0 (59807616e,
LLVM 22.1.2), GNU binutils 2.42, Python 3.12.3 and Capstone 5.0.7.
[Build](build.sh) uses the locked vendored model under empty Cargo
homes, ThinLTO, 16 codegen units and overflow checks. GNU ar extracts
the crate's object members for the scanner. Initial registration used
`--discover --register` then `make catalogue`. Static only.

```sh
p=research/work-items/RE-001-node115-error-drop-rodata
for out in work/drop-a work/drop-b; do
    bash "$p/build.sh" "$out"
    python3 -B "$p/drops.py" "$out" > "$out/replay"
    cmp "$out/replay" "$p/offline.log"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
make verify catalogue-check
```
