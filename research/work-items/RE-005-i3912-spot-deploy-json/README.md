# RE-005 #3912 · Compact and pretty SpotDeployAction

`action-wire`, Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference RE-010 source at `55710c1d70090f32f07ae1040f0c28e1297a34e4`
with the [MessagePack candidate patch](../RE-005-i3912-spot-deploy-rmp/candidate.patch).
Static comparison of original ELF VAs. No captured execution.

## Evidence

Two tag-27 calls in [the dispatcher table](../RE-005-i3912-action-enum-calls/operands.tsv)
lead to these complete .text FDEs. Matching the bodies alone cannot assign
the formatters. The two Rust builds emit identical unlinked text and
distinct outgoing references. The drop symbol linked to 0x53d9ac0 names
the formatter. Each of three format-specific callee bodies also agrees
outside its compiler relocation fields. All three differ in size between
the two builds, excluding the swapped assignment.

| Formatter | Call VA | FDE (exclusive end) | Raw equal | Table | LSDA |
| --- | --- | --- | --- | --- | --- |
| Compact | 0x4d8a02a | 0x53855a0..0x5386fe9 | 5966/6729 | 0x92235c | 0x3a4d10 |
| Pretty | 0x4d8272a | 0x538a2b0..0x538bcf9 | 5965/6729 | 0x92241c | 0x3a523c |

| Helper | Compact VA and bytes | Pretty VA and bytes |
| --- | --- | --- |
| serialize_newtype_variant | 0x5127400, 566 | 0x511f7e0, 869 |
| serialize_struct_variant | 0x5117e90, 538 | 0x5118670, 595 |
| SerializeStructVariant::end | 0x50b3370, 267 | 0x50b3130, 568 |

[Records](comparison.json) cover two independent STT_FUNCs at disjoint
target ranges with one deduplicated [text excerpt](bodies.bin). Neither
is raw-equal. Both match 5929/5929 bytes excluding four-byte object fields
(addend -4): 66 PC32, 98 PLT32, 36 GOTPCREL each. Every literal and
all 16 table offsets are compared. Corruptions of the entry opcode and
each table slot are rejected. Each symbol has 198 equal decoded CFI rows
and a 524-byte raw-equal LSDA with 86 call sites. No padding is counted.

## Reproduce

Use Python 3, Capstone, GNU binutils, patch and Cargo +1.95.0 on Linux x86-64.
The harness, lock and offline dependencies come from RE-010-alt-action-serializers.
The MessagePack packet supplies the isolated Rust patch (wrapped spec and
Token module placement), build and unwind functions. For compact JSON
only, the harness calls serde_json::to_vec(a) in place of to_vec_pretty(a)
to instantiate that writer in the caller crate. Each new build uses
--release --offline --locked --target x86_64-unknown-linux-gnu, ThinLTO,
opt-level 3, overflow checks, two codegen units and -C save-temps.
Two independent output directories per formatter reproduced the bytes,
helper hashes and references with only compiler symbol hash suffixes
ignored, as in the MessagePack packet. See [offline output](offline.log).

```sh
P=research/work-items/RE-005-i3912-spot-deploy-json
python3 "$P/check.py"
python3 "$P/check.py" --build work/json-spot-a
python3 "$P/check.py" --build work/json-spot-b
python3 "$P/check.py" --register
python3 tools/byte_window_overlaps.py
make catalogue
make verify catalogue-check
```

## Remaining gaps

Per writer 13 distinct local callees agree outside relocation fields,
nine differ in size and four GOT or external destinations are recorded.
The child comparisons exclude child relocation values. No helper credit,
whole-component denominator, vtable, full data or linked-image identity
is claimed. No gates change. Next resolve the 589 versus 621 byte
SideMap call through 0x50ec110 with its owning lane.
