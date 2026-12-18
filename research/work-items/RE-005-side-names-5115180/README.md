# RE-005 #3912 · The pretty JSON sideNames field at 0x5115180

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
ELF virtual addresses. Static only, no capture or probe executed.
Base 31c36885b8e209b1717c624c3b84a6e6ced9b88c. Action-wire research
allocation, vendored-crates dependency. No first-party or gate credit.

## Evidence

At 0x50bfbfe the 1,126-byte function starting at 0x50bf960 passes
its stack compound in RDI and the value at input+0x60 in RSI to
0x5115180. It has just called 0x50bc7c0 for nameAndDescription.
At 0x50c1a1f the 1,765-byte function at 0x50c1800 calls the same
writer. Both parents also reference the same key, string escape
and reserve functions. Their names are inferred as OutcomeSettlement
and Template from the field sequences and [the outcome types](../../../src/node115-alt-trading-action-serialize/src/outcome.rs).
Neither parent receives coverage here.

Within [0x5115180,0x5115699) the key is the nine bytes sideNames at
0x91b4c8. The writer starts a pretty array and emits two strings via
0x50a3510. The other compound arm constructs an error with tag 10
and two zeros through the GOT at 0x5115366. [side.rs](side.rs)
tests a two-Text tuple and a constant field name. Original Rust type
and method boundaries remain unknown.

## Implementation and comparison

[build.sh](build.sh) takes the locked RE-010 rmp0814 harness and its
indented JSON binary. Private copies of serde_core 1.0.229 and
serde_json 1.0.154 change inline attributes only. Keep serialize_key
out of line and inline serialize_entry, serialize_value, serialize_field
and both tuple and sequence end methods. These are code generation
hypotheses. Forcing the tuple implementation itself to inline gives
1,318 bytes instead of 1,305 in the same build setting.

Two fresh builds agree on the object code, relocation descriptions,
direct child records and frame. [census.json](census.json) retains
unplaced bytes and destinations. One complete .text FDE, one STT_FUNC,
1,206/1,305 bytes equal before placement, 1,305/1,305 after placement
in [bodies.bin](bodies.bin). No normalization after placement. CIE and
CFI programs agree apart from frame coordinates, no LSDA. No other FDE
or twin counted. See [offline.log](offline.log) for controls.

[census.py](census.py) overwrites the entire target body with 00 and
then ff in memory. Both runs resolve all 28 zero object fields by
symbol, literal or the source location of the following panic. Each
PC32, PLT32 or GOTPCREL field stores destination minus field VA minus
four. The compact field 0x5114e20, the independent key load at
0x50c31e3, the scalar entry 0x506b0f0 and the collector 0x5015930
supply witnesses. The script checks both parent call sites, seven
independent RE-002 linked helper bodies, dynamic slots and serde_json
locations 664:42, 1979:9 and 1989:9. It rejects every destination
shifted by one individually, flipped endpoints, truncation and extension.

Same-build escape and syntax agree outside their own relocation
fields. Same-build key and reserve differ in length (522 vs 520 and
127 vs 142). Their separate RE-002 matches support the addresses,
without establishing a joint build. Panic data layout in the source
binary, other indirect paths, vtables, complete linker and unwind layout
and the component denominator are open. Next rebuild 0x50bf960 while
keeping just this field out of line.

## Reproduce

Linux x86-64, Rust/Cargo 1.95.0, GNU binutils 2.42, Python 3.12.
From repository root with this packet. Release ThinLTO, overflow
checks on, 13 dependency codegen units and four for indented.

```sh
d=research/work-items/RE-005-side-names-5115180
bash "$d/build.sh" work/side10a
bash "$d/build.sh" work/side10b
python3 -B "$d/census.py" --builds work/side10a work/side10b
python3 -B "$d/census.py"
mkdir work/side10control
cp "$d/build.sh" work/side10control/
sed 's/\[inline\]/[inline(always)]/' "$d/side.rs" > work/side10control/side.rs
bash work/side10control/build.sh work/side10neg
nm -S work/side10neg/x86_64-unknown-linux-gnu/release/indented | grep 10side_names
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

Add `--write --register` to the two-build command to regenerate
through register_census_delta and byte_windows_io in
dep-vendored-crates-06.json. Follow with make catalogue.
