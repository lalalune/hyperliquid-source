# RE-002 #3929 · Which inputs reach the sequenced map diagnostic?

RR04 ELF integration, foundation allocation, vendored dependencies.
Linux x86-64 hl-node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 19ef4f833e. All coordinates are ELF VAs with exclusive ends.

## Evidence

The [IndexMap probe](probe.rs) requests a sequence of pairs through
indexmap 2.7.1's map::serde_seq::deserialize. Both the JSON and MessagePack
paths emit a zero-sized SeqVisitor and a serde_core Expected::fmt method
writing the 15 bytes `a sequenced map`. The [replay](check.py) follows
the compiler's object references to the descriptor, the function section
and its literal. It then checks these against every 32-byte Rust vtable
in the [partition](../RE-002-node115-data-objects/objects.tsv.xz) with
the same header, 25-byte method shape and text. It scans .text for direct
RIP-relative LEAs into this set, validating instruction boundaries by
decoding from the containing FDE start.

| Method | Text | MessagePack tables | JSON tables |
| --- | --- | ---: | ---: |
| 0x2a8dff0 | 0x606d64 | 32 | 32 |
| 0x46dd930 | 0x7de6ec | 32 | 32 |
| 0x4e395c0 | 0x918e91 | 32 | 0 |

All **160 tables** agree with a compiler section over 5,120 bytes.
Each has an unrelocated null drop, zero size, alignment one, and a zero
word at +24 where R_X86_64_64 in the object becomes R_X86_64_RELATIVE
in the PIE. The addend must select the matching method at an FDE start.
The only method operand is PC32 +14 with addend -4. The referenced
bytes and length agree. These are observed addresses, with no prediction
of the linker's choice among equivalent bodies.

109 records already had 32 compared bytes in that partition. The other
**51 records, 1,632 bytes including 408 slot bytes**, all belong to the
JSON group. The totals are relative to that snapshot. No registry change,
whole-component denominator or gate request.

## Caller evidence

* 859 MessagePack callers agree over their full FDEs with 16 compiled
  Visitor methods. They give 93,302/110,129 raw and 92,949/92,949 outside
  4,295 four-byte relocation fields. For example the bytes visitor at
  0x2a5f450 loads table 0x6445db0. The first operand identifies the table.
  At relative field offsets +22, +44, +56 and +66 the checker follows
  Unexpected::fmt via GOT 0x64dfed0 to 0x5c4f380, the Expected display
  adapter, a 30-byte formatting template at 0x44f07a, and the rmp-serde
  custom error builder. Every immediate function destination agrees with
  its compiler section outside object relocations. L rows group these
  paths by resolved destinations.
* The remaining 64 references occur once each in 64 longer functions.
  For example at 0x1e29542 in 0x1e29360, RDX receives 0x6422bc0, RSI
  receives the address of the stack visitor, and RDI receives the reader.
  The direct call at 0x1e29551 goes to 0x1d76fd0. Its 775 bytes and the
  second copy at 0x3ef2ab0 match the referenced serde_json
  peek_invalid_type section outside its relocation fields. Each has
  32 of these uses. The probe's 625-byte JSON deserialize_seq matches
  **zero** complete JSON callers. Of the 20-byte argument and call
  sequences, 47 agree outside the two compiler fields, 13 use stack
  displacement 15 instead of 7, two use R12 instead of R14 and two
  change both. The replay records these differences without masking them.

The [offline log](offline.log) records objects and source sections (O, S,
H, JSON), table bytes, slots and previous counts (D), method and literal
VAs (M), caller references (C, J) and complete comparisons (F). F rows
give start, end, FDE address, unwind result, source and target SHA-256,
raw equality count, field count and byte offsets. Across the callers,
three methods and nine helpers, 871 unique FDEs give 95,915/112,969
raw and 95,545/95,545 outside 4,356 PC32, PLT32 and GOTPCREL fields.
All compared unwind records agree. Identical compiler sections reused
at several target addresses give no additional registered credit.

The sequence expectation is consistent with ordered map decoding.
Concrete key and value types, successful entry construction, original
crate versions and indirect uses are unresolved. A custom Visitor can
emit this same expectation. The u64 types are probe parameters. The
helper comparisons do not close the helpers' own references. Next
distinguish the 120-byte and 192-byte entry cleanups at 0x3fc5570 and
0x1e3d400 using independent record models.

## Reproduce

Linux x86-64, Python 3.12.3, NumPy 2.3.5, Capstone 5.0.7, Rust 1.95.0.
[Build](build.sh) uses a scratch copy of the locked
[RE-008 harness](../RE-008-alt-state-type-decoders/harness/artifacts/)
with new entry points. Release O3, ThinLTO, overflow checks, v0 symbols,
serde_json 1.0.154, rmp-serde 1.3.0, serde_core 1.0.229. The checker
adapts the [map visitor comparison](../RE-002-i3929-elf-map-visitors/).
Two clean builds produced identical logs. Negative checks include
a flipped instruction byte, shortened bodies and tables, changed
alignment, omitted slot, shifted addend, adjacent literal and a tuple
formatter at 0x38db600. Only compiler objects and static inputs are read.

```sh
set -eu
p=research/work-items/RE-002-i3929-elf-sequenced-map
for d in seqmap-a seqmap-b; do
    bash "$p/build.sh" "$d"
    python3 -B "$p/check.py" "work/$d" >"work/$d.log"
    cmp "$p/offline.log" "work/$d.log"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
