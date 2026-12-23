# RE-001 #3906 · Rebuilding four SmallMap Content pair readers

Foundation allocation, vendored Serde dependency. Static Linux x86-64
node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference d894d8519a. The question was whether the order of payload,
count and tag stores in the two JSON readers could be reproduced from
Rust and whether the same model also accounts for the MessagePack pair.

## Observations

[Wave 5](../RE-001-node115-foundation-smallmap-content-wave5/records.json)
identifies four SmallMap visitor calls. The checks decode each direct call
from the caller's FDE start. All addresses are ELF VAs with exclusive ends.

| Caller and site | Reader | FDE | LSDA | Raw equal | Equal outside fields |
|---|---|---|---|---:|---:|
|0x377ee30 + 0xd0|0x3b7a1f0..0x3b7a59d|0x123e2c4|0x2f3e24|844/941|837/837|
|0x37b8ca0 + 0xf5|0x3b77e30..0x3b7822e|0x123df04|0x2f3ad8|924/1022|918/918|
|0x37855e0 + 0xbd|0x3b7ace0..0x3b7b13c|0x123e3b8|0x2f3f34|1015/1116|1012/1012|
|0x37a9700 + 0xe5|0x3b80160..0x3b8067f|0x123ecfc|0x2f4774|1210/1311|1207/1207|

Two fresh builds agree on four distinct complete functions. Zero are
raw identical, four agree outside 104 four-byte PC32, PLT32 or GOTPCREL
relocations with addend -4. Totals are 3993/4390 raw and 3974/3974 outside
fields. No instruction reordering is masked. [census.py](census.py) checks
the relocation form and operand, ordered destinations, dynamic slots,
and the complete body after placing each field at its observed destination.
This tests a proposed binding to #115. It does not predict linker layout.

The JSON readers consume pairs of 32-byte Content values. Tag 20 takes
the sequence path. The first element branches on tag 19 and calls
0x3b52b70 in both arms. The second calls 0x3975910 or 0x3a9f2e0.
The MessagePack versions share 0x3b52830 and call 0x3977b10 or 0x3a9bfb0.
Compare the [map readers](../RE-001-node115-foundation-content-text-entries/).
The checked count increment uses 0x6473fb8, private/de.rs line 1575
column 21. Invalid lengths use the tuple tables at 0x646f7d8
and 0x646f8d8 with the same method at 0x38db600. Extra elements use
0x6473b80 with method 0x5c4ef80. CFI agrees outside placement and
trailing alignment. Each 88-byte exception table agrees exactly.

## Implementation and controls

The independent [Rust probe](probe.rs) specializes Vec deserialization
with three newtype layers around String as key and either an enum or
two wrappers around String as value. The shared build retains standalone
read_key and read_value entry points. The scalar visitor and the outer
text wrapper inline their Deserialize methods. The wrapper keeps its
visit_newtype_struct method out of line. The probe uses four codegen
units, checked overflow and MIR level 1 on rustc 1.95.0. These are
sufficient build conditions. The production options are unknown.

[verify.py](verify.py) preserves two failed controls in [records.json](records.json).
They omit both standalone readers and use derived value types.
The default build gives lengths 938, 1022, 1100 and 1301 in table order.
The equal-length text reader misses 712 bytes outside relocation fields.
At MIR level 1 the last two still miss extent at 1109 and 1298 bytes.
The first two have the correct lengths with 70 and 76 differing bytes
outside the fields. Every difference is in two six-instruction sequences.

| Reader | First copy offsets | Second copy offsets | Stack tag slots | Count slot |
|---|---|---|---|---|
|0x3b7a1f0|+0x120..0x143|+0x213..0x236|+0x68, +0x40|+0x38|
|0x3b77e30|+0x120..0x14c|+0x222..0x248|+0x90, +0x70|+0x68|

The target stores the high vector, low vector, count and tag in order.
The control stores the tag, low vector, high vector and count. The loads
cover payload bytes 1..16 and 16..31 inclusive. The symbolic check
tracks both writes of byte 16 and verifies the final stack image and
registers, assuming disjoint sequence and stack storage without faults
or concurrent observation. Changing a source offset fails this check.
The shared build reproduces the target order directly. The strict checks
reject shifts by one byte, short and long inputs, a bit flip at every
byte and independent redirection of every operand.

## Limits

The [census](census.json) includes complete target bytes, helper comparisons,
bindings and unwind records. [bodies.bin](bodies.bin) holds only compiler
output. Both enum deserializers match outside fields, as do the length,
invalid-type and drop helpers. The key helpers measure 118/382 and 111/821
compiled/target bytes. Separate map builds reproduce them. The text
value helpers measure 112/400 and 112/666. Exact domain names, enum data,
source path prefixes, vtable method bodies, recursive calls, unwind closure
and linked identity remain open. No helper or first-party credit and no
gate change. Next compare the value visitors when only the key keeps its
out-of-line newtype visit.

## Reproduction

Linux x86-64, from the repository root with fresh output paths. The
build uses the locked offline wave 5 manifest and true as linker after
object emission. No captured binary or probe executes. See [offline.log](offline.log).

```sh
p=research/work-items/RE-001-content-pair-order-3b7a1f0
(cd "$p" && sha256sum -c MANIFEST.sha256)
for i in a b; do bash "$p/build.sh" pair-shared-$i; done
python3 -B "$p/verify.py" work/pair-shared-{a,b}
python3 -B "$p/census.py" work/pair-shared-{a,b}
python3 -B tools/byte_window_overlaps.py
```

Append --write to each packet Python command for initial capture.
Register with `python3 -B "$p/register.py"` followed by `make catalogue`.
