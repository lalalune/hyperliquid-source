# RE-005 #3912 · Pretty JSON Content serializer at 0x5107960

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Analysis base 669267a1a0. One Serde dependency under foundation
vendored-crates, separate from the [compact writer](../RE-005-content-5109b40/).
No caller, helper, twin, first-party or gate credit.

## Observations

The registered Action tuple and struct variant end routines at
0x50aa680 and 0x50b3130 each span 568 bytes. Both qualify in this
build. Calls at 0x50aa6f0 and 0x50b31a0 select 0x5107960. Both
corresponding object fields at +113 select the same Content::serialize.
The [object](bodies.bin) matches the full .text FDE [0x5107960, 0x5109b31)
in 7,961 of 8,657 positions raw and all 7,881 positions outside
relocations. Linked symbol length, CIE and CFI agree. Neither frame
has an LSDA.

The [record](census.json) accounts for 194 four-byte fields, 103 PLT32,
25 GOTPCREL and 66 PC32. Addends are -4 except for +108 and +220
on two table references. The [replay](census.py) checks the three
28-entry signed-offset tables at 0x91ad1c, 0x91ad8c and 0x91adfc.
Every entry lands on an instruction boundary at its compiled offset.
Case 13 of the first table reaches +1657 and calls the pretty
byte-array writer at 0x50a39e0. Its 943 bytes qualify independently.

All 56 literal references agree, including the digit pairs and the
RawValue discriminator. The two pcmpeqb loads at fields +1887 and
+1895 compare overlapping 16-byte chunks of the 30-byte token.
The comparison excludes adjacent constant-pool data. Seven serde_json
locations agree in column. Local lines shift by 12 for the tuple helper
and by one additional line after the formatter hint. File paths differ.

Of 128 symbol references, 109 resolve to same-build qualifying bodies,
including nine self calls. Thirteen memcpy calls use the verified
import slot 0x64df508. Four GOT references resolve to 0x5d0e0a0 and
0x5d0e4c0. The [earlier linked zmij code](../RE-002-node115-zmij-source-link/)
agrees raw for the 1,050-byte f32 and 945-byte f64 writers. No vtable
dispatch was found.

Two tuple calls have separate [RE-010 witnesses](../RE-010-alt-action-serializers/).
The local tuple entry is 857 bytes against 856 at 0x4fcdae0. The
local end routine at the call to 0x5130dc0 also differs. Both failures
are retained. The replay checks the earlier bodies and their relocation
fields without awarding new coverage for them.

## Inference and controls

The [build](build.sh) adapts the compact experiment, taking the pretty
byte-array writer's address and outlining tuple-variant end. The
[tuple experiment](tuple.py) keeps the existing serde_json method
body in a helper receiving only the serializer, variant and length.
The trait method ignores the enum name and variant index. This models
the observed register arguments. The original source structure remains
unknown. These experiments use scratch copies of the licensed inputs.

The [log](offline.log) checks two clean target directories and the
8,625-byte control retaining all trait arguments at the outlined
tuple call. The replay checks every displacement destination, rejects
both off-by-one sizes and flips one bit at each byte. Deeper helper
references, external memcpy and whole-ELF identity remain open.

## Reproduce

From repository root on Linux x86-64 with fresh paths, rustc 1.95.0,
LLVM 22.1.2, GNU nm 2.42, Python 3.12.3 and Capstone. Locked offline,
checked overflow, release ThinLTO, 13 dependency units and three final
units. No captured or linked executable runs. The two writer experiments
use the same input path for codegen stability. Reproduce each in its
own clean checkout.

```sh
p=research/work-items/RE-005-content-5107960
bash "$p/build.sh"
python3 -B "$p/census.py" work/content71/{pcheck,prepeat,pcontrol} > work/content71/replay
diff -u "$p/offline.log" work/content71/replay
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B tools/byte_window_overlaps.py
```

Use --write --register with the census command and run make catalogue
to regenerate the evidence and registration.
