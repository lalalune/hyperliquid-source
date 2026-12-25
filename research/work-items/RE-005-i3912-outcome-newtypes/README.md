# RE-005 #3912 · Fallible MessagePack outcome newtypes

Action-wire, Linux x86-64 node #115, artifacts/node/115/hl-node,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference 74b44183a4. Can we reproduce the two newtype helpers reached
from the [fallible outcome writers](../RE-005-outcome-fallible-50c0580/)?
Two disjoint dependency FDEs, zero first-party or helper credit. No gate change.

## Evidence

ELF VAs, exclusive ends. The first build mode reproduces the four parent
bodies outside their relocation fields. OutcomeSettlement 0x50c0580
and Template 0x50c1ef0 reference SideMap at 0x91b3d1 and call 0x52f3ba0
at 0x50c0763 and 0x50c20ae. The third call at 0x50ca8d2 is checked
separately. The parent mode gives a 264-byte helper. Replaying the
previous packet's children mode produces its already observed 463-byte
specialization for two text fields. This registers that previously
uncredited comparison once. The tuple end call goes to 0x5324f50.
The literal at 0x935e92 is expected i8 and bytes.

RegisterTokensAndQuestion 0x50cb080 references namedOutcomes at
0x91c1c7, UnvalidatedCollection at 0x935e60 and calls 0x52f46c0
at 0x50cb259. The parent build gives 1120 bytes. Adapting the
[owned collection probe](../RE-005-i3912-named-outcomes/) to borrow
FallibleWriter produces the full 1023 bytes outside operand fields.
The local caller here is only 551 bytes versus 724. The checker follows
its namedOutcomes reference into the newtype symbol. All three pair
calls reach 0x50bc720. Its 156 bytes qualify in that same build with
one call to 0x57ceba0 and two to 0x57cf860. The sequence end at
0x5306e90 and the two other string calls to 0x57cf5d0 qualify too.
This supports a vector of two-string tuple structs. Nominal types are
inferred. The pair is accounted for separately by RE-007.

| FDE | Raw equal | Fixed equal | Fields |
|---|---:|---:|---:|
| 0x52f3ba0..0x52f3d6f | 441/463 | 435/435 | 7 |
| 0x52f46c0..0x52f4abf | 964/1023 | 959/959 | 16 |

[census.py](census.py) checks complete STT_FUNC sections, PC32, PLT32
and GOTPCREL operands (four bytes, addend -4), literal contents, call
roles, allocator slots, panic/error destinations and the unwind PLT.
The checked-add location at 0x64a46c8 agrees by source suffix and
coordinates, encode.rs line 525 column 17. Build path prefixes differ.
[offline.log](offline.log) includes the two sets of 16 relative CFI
rows, absent SideMap LSDA, and exact 48-byte namedOutcomes LSDA at
0x3a2344 with seven sites. Each one-bit change at every byte and
both extent changes are rejected, including changes to displacements.
No vtable operand identified. In both modes write_array_len is 670
versus 735. The SideMap tuple end is 504 versus 489. The fallible
string writer differs in both. Joint parent and child codegen, the
remaining helpers, runtime implementations and final linkage stay open.

## Reproduce

From the repository root on Linux x86-64 with fresh output paths.
Rust/Cargo 1.95.0, Python 3.12, pyelftools 0.33, GNU binutils 2.42.
[build.sh](build.sh) uses the locked control dependencies offline,
rmp-serde 1.3.0 and rmp 0.8.14, ThinLTO, opt-level 3, overflow checks,
three final units. Only static ELF comparisons, no executable runs.

```sh
p=research/work-items/RE-005-i3912-outcome-newtypes
sha256sum artifacts/node/115/hl-node
(cd "$p" && sha256sum -c MANIFEST.sha256)
CARGO_BUILD_JOBS=4 python3 -B research/work-items/RE-005-i3912-liquidate-rmp/liquidate.py work/base87 --build --control
for k in a b; do bash "$p/build.sh" work/base87 "work/out87$k" >"work/out87$k.log" 2>&1; done
python3 -B "$p/census.py" work/out87{a,b} >work/outcheck87.log
diff -u "$p/offline.log" work/outcheck87.log
python3 -B -m unittest tests.test_vendored_p20_rmp_115 tests.test_action_wire_i3912_serializers_rmp0814_115
```

Recording used --record then --register via upsert_windows in the
action-wire shard and make catalogue. Use make verify catalogue-check.
