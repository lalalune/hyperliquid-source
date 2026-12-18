# RE-001 #3906 · Distinguishing the JSON spot and perpetual level maps

Foundation. Static analysis of Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 98d620e7ae with the MIT RE-008-alt-oracle-hip3-template
models and the generic visitor from RE-001-node115-foundation-stream-rows.
All coordinates are ELF VAs. No captured or reconstructed executable runs.

## Evidence

The two full .eh_frame ranges each have a separately compiled Rust
STT_FUNC. The object bodies share the same 634 bytes before linking.
Their relocation symbols and target body hashes differ. replay.py
checks each edge in the two caller paths. offline.log records all sites.

| Observation | Spot candidate | Perpetual candidate |
|---|---|---|
| Outer reader | 0x3efb050 | 0x4042ae0 |
| Book reader with halfs field | 0x4095ef0 | 0x41177d0 |
| Map call site | 0x3cad112 | 0x3c83fa2 |
| Visitor extent | [0x374fdf0, 0x375006a) | [0x3752a60, 0x3752cda) |
| Value seed → Level reader | 0x3f4a640 → 0x40c1080 | 0x3f49640 → 0x3fd6200 |
| Conversion → BTreeMap collector | 0x3cb3d30 → 0x3891150 | 0x3cb8970 → 0x3886eb0 |
| Vector cleanup | 0x36d4140 | 0x36d3010 |

The first outer reader loads spot_books at 0x3efec56. The second
loads books at 0x4043543 and perp_to_annotation at 0x40445e2.
Both paths descend through a reader with halfs and reach value readers
with q and z references. This supports the assignments in the table.
The field names are observations. The Rust market names are inferences.
In particular the shared price-key call at 0x3f4c830 cannot distinguish
the markets. Earlier layout comparisons using PerpMarket for both
collection bodies supply no independent market attribution.

## Implementation and comparison

src/main.rs instantiates both market visitors, keeping MessagePack and
two JSON consumers. src/lib.rs retains row push and collection functions.
Each JSON map receives DL as the first-entry flag. A zero key result at
+0xbe branches to collection at +0x19d. The row copy passes 136 to
memcpy through slot 0x64df508. Both readers use the duplicate key
literal at 0x79dce8. An earlier build that retained the PriorityKey
BTreeMap iterators yielded 705-byte JSON maps with inlined cleanup.
The current build leaves Vec destruction out of line at 0x3da3510.

Two clean builds agree. Both visitors match 572/634 bytes raw and
566/566 outside 17 actual four-byte PC32, PLT32 or GOTPCREL fields
with addend -4. In total 1,144/1,268 raw, 1,132/1,132 outside fields.
Zero fully raw matches. bodies.bin contains both object functions.
census.json contains hashes, raw differences, field locations, symbols,
bindings, helper checks and LSDA bytes. CFI excludes the personality
pointer, CIE reference, starting VA and LSDA pointer. Replay checks
the associated records, personality slot 0x64efa28 to 0x5cad7b0,
LSDA bytes, GOT destinations and _Unwind_Resume PLT separately.

The two distinct instantiations qualify with separate value, conversion
and vector-drop symbols. All six helpers also qualify outside their own
fields. The value and conversion routes include checked calls to their
respective Level readers, collectors and cleanup paths. The compiler
uses the same PerpMarket tuple destructor for both, matching the shared
target 0x36d0ba0. It earns no extra credit. As controls, all six
cross-market destination substitutions, each field mutation and
redirecting pending-row cleanup to vector cleanup pass masking but fail
the destination checks. Opcode corruption and a one-byte shift fail
the byte comparison.

## Reproduce

Run from repository root on Linux x86-64 with rustc 1.95.0 (59807616e,
LLVM 22.1.2), Python 3.12.3, pyelftools 0.33, Capstone 5.0.7 and GNU
c++filt 2.42. Use fresh output directories. build.sh selects offline
locked dependencies, v0 symbols, release ThinLTO, overflow checks,
16 codegen units and five jobs.

```sh
p=research/work-items/RE-001-node115-foundation-json-level-rows
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/build.sh" work/level18-1
bash "$p/build.sh" work/level18-2
python3 -B "$p/replay.py" work/level18-1 work/level18-2 >work/check18-level.log
cmp "$p/offline.log" work/check18-level.log
python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify
```

## Remaining gaps

No helper or additional twin credit. The common key reader compiles
to 145/184 bytes. Growth, transitive call destinations, data, indirect
dispatch, vtables, original types and whole-program identity remain open.
The MessagePack visitor at 0x373fab0 still differs in length (1,151
vs 1,262). Next check the key decoding path in that specialization.
No gate requested.
