# RE-005 #3912 · Outcome Template pretty JSON at 0x50c1800

Action-wire, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 1c045ccc4824002cc0cd0b803740a6d187b52d07. ELF virtual addresses.
Static analysis only. Neither the probe nor a captured executable ran.

## Evidence

The complete FDE [0x50c1800,0x50c1ee5) has three observed callers.
The [RE-010](../RE-010-alt-action-serializers/) sequence collector
0x505e720 calls it at 0x505e88f. The third compiler relocation names
Template::serialize. The OutcomeDeployOperation writer at 0x50c35b0
calls it at 0x50c45e6 and 0x50c4bfb.

The writer sends id, role, nameAndDescription and keywordToHint to
0x510d230 in that order. The role can be the string question, a
standaloneOutcome with sideNames (0x50c1a1f calls 0x5115180), or a
questionOutcome with parent. The two struct variants start through
0x4fcde40 and finish through 0x51318d0. At 0x50c1c61 the code scales
ring indices by 32. The other path loads tree state. Both construct a
stack iterator passed to 0x5058d60 at 0x50c1cb5. A nonzero result skips
the success flag and final struct end. Inspect with GNU binutils 2.42.

```sh
objdump -d --start-address=0x50c1800 --stop-address=0x50c1ee5 artifacts/node/115/hl-node
```

[template.rs](template.rs) tests the field layout and variant forms of
the existing [outcome module](../../../src/node115-alt-trading-action-serialize/src/outcome.rs).
It uses Text and a pair of Text values, with a dedicated serializer for
the side names. Hints writes the L1Map iterator directly. This supports
the wire shape. Exact wrapper types and the concrete map element
serializer remain open. A second writer for OutcomeSettlement gives
the sideNames field two callers. A variable-length variant probe keeps
the length parameter live. These are code generation controls only.

## Implementation and comparison

[build.sh](build.sh) uses the locked RE-010 indented harness and private
copies of serde_core 1.0.229 and serde_json 1.0.154. It forces inline
entry and tuple and sequence ends, and outlines key, struct end and
variant end. Two clean rustc 1.95.0 ThinLTO builds agree on the object,
relocations, helpers and frame. Several local symbols for the variant
start share a name. The linked call and object comparison select the
843-byte definition over a 724-byte alternative.

[census.py](census.py) checks all eight literals against 0x50c2320.
It recovers the shared calls and panic operands from 0x50bf960 and
0x50c35b0 and checks the dynamic slots and serde_json locations
664:42, 747:42 and 2022:9. The sequence destination is a hypothesis
from the [pair store](../RE-002-i3929-pair-store-json-seq/) comparison
with stand-in types. Each PC32, PLT32 or GOTPCREL field uses destination
minus field VA minus four. Filling the parent with 00 and ff gives
identical placements. These are diagnostics using other node bytes.

One first-party function, 1,613/1,765 raw bytes equal in the untouched
[bodies.bin](bodies.bin), 1,593/1,593 fixed bytes equal outside 43
four-byte fields. Zero raw-equal functions. CIE and CFI programs agree
without frame addresses, no LSDA. [census.json](census.json) records
the object, fields and helper results. [offline.log](offline.log) shows
the wrong-destination, endpoint and length controls. Two codegen units
keep the size but reverse a load and LEA at offsets 868–876. Forcing
format_escaped_str inline at two units changes the escape arguments and
gives 1,771 bytes. Both fail.

The escape, variant start, sideNames and pair helpers qualify outside
their relocations. The key, variant end, sequence collector, struct end
and reserve differ in size. No credit for helpers or callers. Their joint
build, full linker layout, transitive data and vtables, and component
identity remain open. No gate change. Next compare the enclosing enum
writer at 0x50c35b0 with the same field specializations.

## Reproduce

From repository root on Linux x86-64 with Python 3.12 and Cargo 1.95.0.
Release, overflow checks, 13 dependency codegen units, four binary units
unless overridden. Use fresh output paths.

```sh
d=research/work-items/RE-005-outcome-template-50c1800
bash "$d/build.sh" work/tpl11a
bash "$d/build.sh" work/tpl11b
python3 -B "$d/census.py" --builds work/tpl11a work/tpl11b
python3 -B "$d/census.py"
units=2 bash "$d/build.sh" work/tpl11two
units=2 bash "$d/build.sh" work/tpl11neg control
python3 -B "$d/control.py" work/tpl11two work/tpl11neg
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 -B tools/byte_window_overlaps.py
make verify catalogue-check
```

Add `--write --register` to the two-build comparison for regeneration
through register_census_delta and byte_windows_io in fp-action-wire.json.
Then run make catalogue.
