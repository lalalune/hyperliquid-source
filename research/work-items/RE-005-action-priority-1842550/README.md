# RE-005 #3912 · Nine priority fields, three required positions

Component action-wire. ELF virtual addresses in Linux x86-64 node #115
artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference e8398345f8 with decoder helpers landed in 236443b995.
Static analysis only. No captured node or probe execution.

## Evidence

Can the RE-010 direct vote decoder reproduce NewPriorityRateDelayParams
at 0x1842550..0x1842e25, including the helper calls? The
[family B](../RE-002-node115-serde-family-b/) comparison already
registers this FDE. Its harness specifies defaults starting at w.
The direct harness uses Option on every field. With the duration and
decimal wrappers alone the section spans 2,367 bytes. Adding only
the six derive defaults for w, e, b, m, a and A gives 2,261 bytes with
the same SHA-256 as the registered family B object slice. The two
harness definitions still differ, including the type of m.

At +40, +1164 and +1298 the compiler references “struct
NewPriorityRateDelayParams with 9 elements”. Each displacement is followed
seven bytes later by a reference to the same Expected table. The calls
at +59, +1186 and +1320 select 0x17fbb40. These are three missing-field
paths for a nine-position sequence. The control removes all six defaults
at once. It does not establish each annotation independently.

## Calls and comparison

[priority.py](priority.py) matches four other complete compiled
sections by symbol stem, literal, bytes and relocations. Within each
build, group references by exact symbol and relocation kind, with
local symbols confined to their object. Use the peers alone to
predict the priority visitor's calls and slots. The first two fields
and the fields at +504 and +682 use the same visit_u8 symbol as
0x1870740 +199. The decimal at +392 agrees with +290 in both that
visitor and Reserve. The bool at +603 agrees with 0x180f630 +749.
The type names follow those field roles and are inferences.

For each final read, follow its global next_element_seed definition.
Search all same-size FDEs starting in [0x1400000,0x2624460) for
fixed-byte matches. Exactly one in each set uses the inner call
predicted from the other callers. The last row is a separate control.

| Outer displacement | Fixed candidates | Selected seed range | Inner displacement and destination | Raw equal |
| --- | ---: | --- | --- | ---: |
| priority +732 | 7 | 0x233fd10..0x233fda6 | +75 to 0x264cf90 | 139/150 |
| priority +794 | 3 | 0x23413c0..0x234144f | +69 to 0x2650710 | 132/143 |
| priority +843 | 4 | 0x23403f0..0x2340495 | +81 to 0x264ec60 | 154/165 |
| Reserve 0x186c130 +1073 and +1141 | 4 | 0x233f480..0x233f525 | +81 to 0x2651fa0 | 154/165 |

The two 165-byte sections have one source hash. Their different calls
select duration and decimal respectively. Reserve +1023 agrees with
the count seed. Vault modification +783 and SetOutcomeConstants
0x186f980 +813 agree with the bool seed. For the seed overflow path,
the location comes from Reserve +2018 and SetOutcomeConstants +927.
The panic slot agrees with other callers of the same symbol.

Apply the [Expected comparison](../RE-005-action-expected-180f630/)
rule to the shared table at 0x641ce90. The only matching descriptor
within 0x3000 bytes above it is 0x641f040. This is a target-specific
proximity assumption. The 39 priority and 12 seed relocation fields
are four-byte signed PC-relative displacements with addend −4.
[priority.json](priority.json) records original sections, all masks,
witness sites, candidate sets, placements and frame comparisons.
Before placement the priority visitor agrees at 2,114/2,261 bytes
and all 2,105 fixed bytes. All five bodies are relocation-qualified,
zero raw-equal. After diagnostic placement all bytes agree. Flipping
byte zero or any placed field must fail. The CIE and FDE records agree
after placing PC, CIE distance and applicable personality and LSDA
references. The priority LSDA matches verbatim. No seed has an LSDA.

## Direct MessagePack caller and JSON control

[direct.py](direct.py) follows the local symbol at +3815 in MessagePack
any_inner 0x1981140..0x198378a to the exact byte visitor in the same
object. The call selects 0x1842550. At +2949, +4012 and +5494 the
MessagePack function uses the same descriptor as the byte visitor.
These four placements improve equality from 9,222 to 9,238 of 9,802
bytes. All 9,198 fixed bytes agree. The direct JSON struct reader
0x1e82f80..0x1e848b9 agrees at 6,001 of 6,457 bytes and all 5,977
fixed bytes. Check all three JSON descriptors without placing them.
There are 147 and 120 remaining relocation fields respectively.
Both CIE/FDE comparisons pass after placement, including the LSDA
comparison. The unlinked body hashes reproduce the family B results.

Removing the six defaults from the direct harness gives 9,750 and
6,513 bytes respectively. The number of references to the struct
descriptor grows from three in each to nine and seven respectively.
[direct.json](direct.json) preserves these two positive comparisons
separately from the five above. The negative sizes and hashes are in
the offline log.

These results overlap existing comparisons and add no registry credit.
The selected callers test symbol relationships in this build. They do
not determine the original type names, linked addresses independently
of #115, GOT contents, behavior on valid payloads or transitive helper
identity. No progress gate requested. Next compare missing-field paths
in the buffered reader of this same struct.

## Reproduce

Linux x86-64, Python 3.12.3, rustc 1.95.0, LLVM 22.1.2. [build.sh](build.sh)
uses fresh copies of the locked RE-010 harness, offline release, opt-level
3, overflow checks, 24 units, ThinLTO and save-temps. [offline.log](offline.log)
records both builds and the negative control. Unit hashes, Rust symbol
suffixes and object frame offsets can differ across builds.

~~~sh
p=research/work-items/RE-005-action-priority-1842550
for d in work/priority-one work/priority-two; do
  bash "$p/build.sh" "$d"
  python3 -B "$p/priority.py" --objects "$d/target"
  python3 -B "$p/direct.py" --objects "$d/target"
done
sed '/^for field in "webmaA":/,+1d' "$p/build.sh" >work/priority-control.sh
bash work/priority-control.sh work/priority-control
python3 -B "$p/priority.py" --control work/priority-control/target
python3 -B "$p/direct.py" --control work/priority-control/target
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests/test_alt_action_deserializers_115.py
make verify catalogue-check
~~~
