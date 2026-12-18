# RE-001 #3906 · QuestionSpec reader at 0x2fed9d0

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference 6fbce5931b. Which reader accounts for the named-type
foundation lead at 0x2fed9d0, including the partial-set cleanup?

## Evidence

The foundation-owner-evidence functions.tsv names this address as
a foundation lead. The later function-owners owners.tsv.gz assigns
both this FDE and its caller to exchange by reviewed type QuestionSpec.
Use exchange for this visitor, consistent with the separate 1,258-byte
visitor at 0x483a970 in RE-001-node115-l1-settled-fields.

ELF VA [0x2fed9d0,0x2fedf1f), FDE 0x11c53f4. The call at 0x30b185d
in 0x30b07c0 reaches the visitor. This caller loads the same descriptor
at 0x30b09cd, 0x30b1909, 0x30b2054 and 0x30b207e. Its call at
0x30b212a shares the tree drop 0x392e0b0. The length error paths reference
0x64648d0, whose pointer and length select the 35 bytes of
“struct QuestionSpec with 5 elements”. The adjacent expected-type
operand selects vtable 0x64624d0. Its 32 bytes match before applying
the method relocation at +24. The target resolves that slot to
0x5c4f180. The compiled symbol names Expected::fmt for &str.

The calls at 0x2feda5a and 0x2fedacc share the string path. The next
three sites call 0x3c04a20, 0x380b2a0 and 0x3804120. The model
identifies Outcome, a set of live outcomes and a defaultable set of
settled outcomes. The compiled visitor reads copied bytes through
serde SeqDeserializer with MessagePack errors. This does not establish
the record's general wire encoding.

## Implementation and comparison

main.rs instantiates the MIT declarations in the locked
RE-008-alt-oracle-hip3-template library through rmp_serde::from_slice.
Retaining both consuming directions of the live set gives an inline
drain loop with a call to 0x390d330 at 0x2fede75. Removing both
iterator uses while preserving the six record readers shortens the
same visitor to 1,128 bytes. Neither build executes its output.

Both builds reproduce 1,234/1,359 raw bytes and 1,227/1,227 outside
33 disjoint four-byte PC32, PLT32 and GOTPCREL operands with addend
-4. bodies.bin holds the unlinked Rust body. census.json gives hashes,
fields, names, bindings, GOT targets and separate helper checks.
The 88 LSDA bytes agree. CFI checks exclude the personality, CIE
delta, initial PC and LSDA pointer and check the personality slot
separately. The checker rejects a shifted start, truncation, extension
and one low-bit mutation per offset. Five substituted destinations,
including switched set readers, survive masking and fail binding.

Six helpers match outside their fields. The drain is 850 versus 834
bytes and the surrounding any_inner reader measured 11,517 versus
10,396. The panic location at 0x6473f88 agrees on src/de/value.rs,
line 1096, column 17. Its path differs (84 bytes in the probe versus
64 in the ELF). The formatter body, full path, recursive bindings,
original types and complete executable remain open. No caller, twin,
helper or gate credit. Next isolate the 16-byte drain difference.

## Reproduce

Use Linux x86-64, rustc 1.95.0 (59807616e, LLVM 22.1.2), Python
3.12.3, Capstone 5.0.7, pyelftools 0.33 and binutils 2.42.
Run at repository root in fresh directories. The build reuses the
locked offline validator-action-rows dependency build. Append --reuse
only for directories already built by that packet. The final probe
uses opt-level 3, overflow checks, 16 ThinLTO units and v0 symbols.
Static only. No captured binary runs.

```sh
p=research/work-items/RE-001-question-bytes-2fed9d0
(cd "$p" && sha256sum --quiet -c MANIFEST.sha256)
for i in 1 2; do bash "$p/build.sh" "work/iter21/clean$i"; done
python3 -B "$p/check.py" work/iter21/clean1 work/iter21/clean2 >work/iter21/qreplay
cmp "$p/offline.log" work/iter21/qreplay
python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify
python3 tools/byte_window_overlaps.py
```

Initial generation adds --write to check.py and --register to census.py.
