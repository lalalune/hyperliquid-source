# RE-001 #3906 · Distinguishing the vote decoders at 0x32d2730, 0x30edd40 and 0x3342410

Linux x86-64 hl-node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static only. Reference 8601f56194. Which different field types can be distinguished below three
foundation map visitors with identical unplaced code at 0x3756240,
0x3735ec0 and 0x373ffa0? The [original map comparison](../RE-008-alt-vote-trackers)
identifies eight possible placements of its compiled visitor body.

## Evidence

ELF VAs with exclusive ends. Each interval is a full .eh_frame FDE
and has an equal-size post-ThinLTO STT_FUNC in each build.

| Function | Caller instruction | Raw equal | Outside fields | LSDA bytes |
|---|---|---:|---:|---:|
| 0x3756240..0x37565e7 map visitor, prior window | witness | 862/935 | 859/859 | 68 |
| 0x32d2730..0x32d3c90 any_inner | 0x375634f | 5177/5472 | 5168/5168 | 168 |
| 0x2ffbfd0..0x2ffc280 copied-byte visit_seq | 0x32d307e | 625/688 | 620/620 | 48 |
| 0x3735ec0..0x3736267 map visitor, prior window | witness | 862/935 | 859/859 | 68 |
| 0x30edd40..0x30ef294 any_inner | 0x3735fcf | 5169/5460 | 5156/5156 | 168 |
| 0x2ffc280..0x2ffc530 copied-byte visit_seq, prior window | 0x30ee68a | 625/688 | 620/620 | 48 |
| 0x373ffa0..0x3740347 map visitor, prior window | witness | 862/935 | 859/859 | 68 |
| 0x3342410..0x334397d any_inner | 0x37400af | 5194/5485 | 5185/5185 | 176 |
| 0x2ffc530..0x2ffc7e0 copied-byte visit_seq, prior window | 0x3342d44 | 625/688 | 620/620 | 48 |

All six E8 sites name the selected callee symbols in the same compilation.
All three caller body hashes agree with the earlier windows. The callers,
0x2ffc280 and 0x2ffc530 earn no additional credit. Each outer reader follows the foundation vendored-crates
allocation of [the earlier decoder](../RE-001-foundation-value-seq).
The copied-byte visitor follows the consensus allocation of its
[ValueState siblings](../RE-001-node115-foundation-value-state-visit-seq).

At 0x30edd40, the two sets of map calls are distinct. The fields
at +0x206 and +0x9b4 reach 0x3299df0, while +0x2cf and +0x3b8 reach
0x31a5500. Both full 2073-byte helpers qualify. At 0x2ffc280 the
two byte visitors also differ (0x35ff0e0 and 0x35fda90). The tables
at 0x692d4c and 0x6930d0 contain 225 and 18 signed offsets.
The [earlier decoder](../RE-001-foundation-value-seq) at 0x1c1d0b0
has the same length. Comparing unplaced objects leaves exactly two
differences. At +0x4be and +0x4c2, shift 3 and scale 8 instead of
shift 5 and scale 2 give a secondary row stride of 72 instead of 96.
Replaying the earlier object with the same mask fails.

At 0x3342410 the corresponding fields are +0x209 and +0x99e
for 0x3304870 and +0x2db and +0x3c4 for 0x33194c0. The dispatch tables
start at 0x742efc and 0x743280. Byte visitors at 0x3600ea0 and
0x35fe030 are distinct. The 2073-byte 0x33194c0 qualifies. The
[empty key study](../RE-001-map-empty-key-3793bf0) constrains the other
helper separately.

At 0x32d2730 dispatch uses tables at 0x721b74 and 0x721ef8. The compiler's
225 and 18 signed offsets resolve to 17 and 9 distinct arms respectively.
Each points to a decoded instruction. Field strings vks at 0x796429 and
hvs at 0x79642c occur in both missing and duplicate diagnostics. All
four map calls at displacement offsets +0x206, +0x2cf, +0x3b8 and
+0x9b8 bind to 0x318d340. Both byte visitor calls at 0x2ffc04f
and 0x2ffc0de bind to 0x3602d80. Both helpers qualify independently
in this build. The description at 0x79760b reads
`struct ValueState with 2 elements`. The Expected vtable at 0x64624d0
has size 16 and alignment 8. Its method resolves to 0x5c4f180.

## Implementation and controls

The MIT probe instantiates the existing L1Map, ValueState and CValidator
definitions from RE-008-alt-oracle-hip3-template. At 0x32d2730 both fields use the
same 20-byte key model and unit values. The code and bindings support
equal field representations. They cannot uniquely name those keys.
With all three conditional tree walks removed, the CValidator inner visitor is 563 bytes
and the enclosing decoder is 5546. The positive build retains a second
consumer of BTreeMap rows. The cleanup now calls dying_next at 0x39094e0
and the drop at 0x3002440. The walk models optimization context only.

For 0x30edd40 the model pairs Validator and NoVoter keys with the
Signature layout. NoVoter has no variants. The control gives 5534
bytes here. A 72-byte stride alone cannot prove this key choice.
At 0x3342410 the secondary key is also modeled as NoVoter, but the
value is unit. Retaining the consuming walk on the zero-sized pair
changes the outer decoder from 5540 to 5485 bytes. The map helper
at 0x3304870 fails (1372/2179). The harness preallocation calculation
divides by the row size and lacks the zero-size guard. Never run this
probe to infer wire behavior. The matching outer function alone
does not establish semantics of its called map readers.

Four new windows, 16165/17105 raw, 16129/16129 outside 244 four-byte ELF
PC32, PLT32 and GOTPCREL fields. None is raw-identical. Addends
are -4 except +896 for each second dispatch table. The replay resolves
signed displacements and GOT slots, checks repeated symbols, reapplies
observed destinations, and compares CFI tails and complete LSDA bytes.
It rejects shifts, truncations, omission of any field, one low-bit
change at every placed byte and changes to each table entry. A field
flip passes masking alone. [census.json](census.json) records raw
differences, names, binding order, tables, unwind and local helper
comparisons. [offline.log](offline.log) retains the two runs and control.

## Reproduce

From the repository root with Python 3.12, pyelftools 0.33, Capstone 5,
Cargo and rustc 1.95.0. Locked offline dependencies include serde 1.0.229,
rmp-serde 1.3.0 and tikv-jemallocator 0.6.0. Release, ThinLTO, overflow
checks, 16 units, v0 mangling. Use fresh directories. No binaries run.

~~~sh
base=research/work-items/RE-001-node115-foundation-json-evm-user-rows
p=research/work-items/RE-001-node115-foundation-vote-pair
for i in a b; do
  bash "$base/build.sh" work/deps75$i
  bash "$p/build.sh" work/deps75$i work/all83$i -Ccodegen-units=16 --cfg walk_second
done
bash "$p/build.sh" work/deps75a work/all83c -Ccodegen-units=16
python3 -B "$p/rebuild.py" work/all83{a,b,c} >work/pair83.log
cmp "$p/offline.log" work/pair83.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify
~~~

Initial capture appends --write to rebuild.py, then uses census.py
--register and make catalogue.

## Remaining gaps

Of 83 parent and local callee pairs (63 distinct destinations),
70 agree outside fields. The check uses the first call per pair,
matching the symbol within the defining object for local definitions.
The 938-byte dying_next at 0x39094e0 differs at 766 unmasked bytes.
0x3909890 and 0x3911120 measure 958/938. Drops at 0x30273d0, 0x301b550, 0x301e300 and
0x301d340 differ by two bytes each. The map collectors 0x3cb80c0, 0x3cb7870
and 0x3cb3f00 measure 255/256. No extra helper credit. The rmp-serde
Locations agree on lines and columns but differ in path length (79 vs
61). The serde_core Location at 0x6473f88 is checked on the target only.
Full path, CIE, personality, vtable method, recursive callee and whole
ELF identity remain open. No gate change. Next isolate why 0x39094e0
differs despite the same stride and extent.
