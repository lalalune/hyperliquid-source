# RE-005 #3912 · Compact JSON Content serializer at 0x5109b40

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Analysis base 669267a1a0. One Serde dependency under foundation
vendored-crates. No caller, helper, twin, first-party or gate credit.

## Observations

The previously registered Action tuple and struct variant end routines
at 0x50aabc0 and 0x50b3370 each span 267 bytes. The calls at 0x50aac15
and 0x50b33c5 both go to 0x5109b40. In each build the same two objects
qualify at these callers, and the relocation at +86 selects precisely
the same Content::serialize symbol. The [object](bodies.bin) matches
the complete .text FDE [0x5109b40, 0x510bc0d) in 7,797 of 8,397 positions
raw and all 7,709 positions outside relocations. Linked symbol length,
CIE and CFI agree with the target. Neither frame has an LSDA.

The [record](census.json) accounts for 172 four-byte fields, 117 PLT32,
11 GOTPCREL and 44 PC32. Addends are -4 except for one table reference
with +108 and four with +220. The [replay](census.py) checks six
references to three 28-entry signed-offset tables at 0x91ae6c,
0x91aedc and 0x91af4c. Every case lands on an instruction boundary
at its compiled offset. The first table takes case 13 to +1682,
which calls 0x50a3740 through the field at +1694. The compiled
byte-array writer independently qualifies over 667 bytes.

All 38 literal references agree, including the digit pairs and the
RawValue discriminator. Two pcmpeqb instructions at 0x510a48c and
0x510a494 read 16 bytes each at 0x455fd0 and 0x4536b0. Together these
cover the 30-byte token with two overlapping bytes. Only the two
actual SIMD loads are compared, excluding adjacent constant-pool data.

Of 128 symbol references, 118 resolve to same-build relocation-qualified
bodies including 14 self calls and one syntax error through a GOT slot.
Four GOT references resolve through RELATIVE entries to 0x5d0e0a0 and
0x5d0e4c0. The [earlier linked zmij code](../RE-002-node115-zmij-source-link/)
agrees raw for the 1,050-byte f32 and 945-byte f64 writers respectively.
Six memcpy calls use the verified import slot 0x64df508. No vtable
dispatch was found.

## Inference and controls

The [build](build.sh) uses the locked RE-010 Action model, wrapped l
and x and [Project](../RE-005-map-collectors-50548f0/). The harness
instantiates compact JSON directly and excludes the redundant library
entry point. The byte-array formatter and zmij float methods stay out
of line. Taking the compact byte-array formatter's address preserves
its calling convention. These choices reproduce the code generation.
They do not establish original module structure or compiler attributes.

The [log](offline.log) checks two clean target directories and a
same-size negative control. Using a function item without taking its
address changes four fixed bytes at +1684, +1688, +1691 and +1692.
The control passes the inner vector in RDI where the target passes
the writer in RSI. The replay checks the full displacement destinations
and rejects both off-by-one sizes and a bit flip at every position.

## Reproduce

From repository root with fresh output paths on Linux x86-64, rustc
1.95.0, LLVM 22.1.2, GNU nm 2.42, Python 3.12.3 and Capstone.
Checked overflow, release ThinLTO, 13 dependency units and three
final units. No captured or linked executable runs.

```sh
p=research/work-items/RE-005-content-5109b40
bash "$p/build.sh"
python3 -B "$p/census.py" work/content71/{check,repeat,control} > work/content71/replay
diff -u "$p/offline.log" work/content71/replay
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B tools/byte_window_overlaps.py
```

Use --write --register with the census command to regenerate and
register, then run make catalogue. Reproduce the [pretty writer](../RE-005-content-5107960/)
in a separate clean checkout as the experiments share the input path.
Deeper callee relocations, external memcpy and whole-ELF identity remain open.
