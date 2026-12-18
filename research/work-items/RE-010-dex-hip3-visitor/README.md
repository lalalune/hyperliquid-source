# RE-010 #3920 · Which Hip3 sequence visitor does 0x4ae7bd0 call?

Component `dex-registry`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All addresses are ELF VAs. Static only. This registers one first-party FDE.
No gate request.

## Reproduce

From the repository root on Linux x86-64 with Python 3, pyelftools 0.33
and the locked offline Cargo inputs available, run

```sh
p=research/work-items/RE-010-dex-hip3-visitor
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/census.py" > work/dex-hip3-visitor.log
cmp "$p/offline.log" work/dex-hip3-visitor.log
```

Two fresh builds produced identical [object text](bodies.bin),
[census](census.json) and [log](offline.log). The default replay uses
a fresh target directory under work/ and checks both captures. Only
`--write` updates the binary and JSON. No captured program ran.

Reuse the MIT [batch 10 harness](../RE-007-node115-dex-registry-identity-batch-10/harness)
at 64667fec4e, tree 57e91ce9b22f80b660fb485142bc06f693b09b9b.
The source is l/src/dex.rs, enum MainOrHip3, derive Deserialize.
Use its Cargo.lock and release profile unchanged, rustc 1.95.0,
ThinLTO, 64 codegen units for alt_state_decode, overflow checks on,
`-C save-temps -C symbol-mangling-version=v0 -C llvm-args=-import-instr-limit=70`.
The script remaps the serde_core and hashbrown paths to the literal
prefixes observed in #115. The import limit is the batch 10 experiment,
and harness/a is its allocator-api2 stand-in. Neither establishes the
production build graph.

## Evidence

The [scope split](../RE-007-node115-dex-registry-scope-split/README.md)
identifies the parent and assigns the reader to this component.
In both the 12,322-byte compiled parent and #115 the call at +0x14bc
uses a rel32 field at +5309. At 0x4ae908c the bytes `e8 1f 08 d5 ff`
resolve to 0x48398b0. The corresponding PLT32 names the generated
visit_seq over SeqDeserializer of copied slice bytes and rmp_serde
decode errors. The object STT_FUNC and target FDE cover 2,202 bytes,
[0x48398b0, 0x483a14a). FDE 0x12cdd84, CIE 0x103d604 and 116 bytes
of LSDA at 0x353b80 agree after placing unwind references. See
[tree.py](../RE-010-dex-cap-tree/tree.py) for the CFI and LSDA checks.

The sequence order inferred from the derive and direct edges is
Hip3Limits, boxed Hip3Schema, Hip3State, Hip3BackstopLiquidatorState,
optional Hip3StarState and the deployer fee pair map. At 0x6499cc8 a
relative pointer targets the 47 bytes at 0x911426 naming the six-element
Hip3 variant. The Expected vtable at 0x64978f8 has size 16, alignment 8
and a raw-equal 23-byte fmt method at 0x5c4f180. The empty table at
0x649a358 points to 16 bytes of 0xff at 0x450150. References to its
second half use PC32 addend +12. The three overflow locations agree
including full paths, lengths, line and column numbers.

## Implementation and comparison

2,027/2,202 bytes equal raw. All 2,015 comparable bytes agree after 46
four-byte RELA fields and the three-byte register-preserving TLS rewrite
accepted by tools/byte_progress.py. No other mask. Independently of the
mask, replay each field with the recorded VA and the ELF addend. These
placements are observations from this target. They do not recover its
link map. At +803 the GOTTPOFF load `4c 8b 2d 00 00 00 00` becomes
`49 c7 c5 b0 fb ff ff`. The -1104 displacement falls at 0x63f38d0
in the PT_TLS template's .tbss. The LocalKey slot at 0x64978f0 resolves
to 0x484e0a0. Its two references at +3 and +43 use the same object
RandomState KEYS symbol and the same target displacement. Both paths
reach 0x4e39080. Target symbol names remain inferred.

Twelve of thirteen distinct direct Rust callees qualify, plus the two
indirect methods above. The 320-byte boxed schema helper at 0x4e17580
matches 246 bytes raw, 244/280 outside fields. Its error copy uses a
different load/store order starting at +0x90. CFI and exception tables
agree even there. Three GOT slots resolve by RELATIVE to 0x635de30,
0x1681da0 and 0x1680cab. The two resume calls land at PLT 0x63f0a50,
JUMP_SLOT 0x64ee178 for _Unwind_Resume. External implementations,
allocator behavior and transitive helper placements remain open.
No helper is counted again.

## Controls and remaining work

Omitting any single field leaves differences. A changed first opcode
fails qualification. A wrong TLS destination register fails the named
rewrite. A changed TLS immediate or redirected schema call survives
masking and fails fixed placement. Redirecting the parent fails the
edge check. The 2,230-byte sibling at 0x1865570 fails the extent test.
The parent itself differs at 1,892 unmasked bytes. No claim of parent,
sibling, whole-component or runtime equivalence. Next isolate the
boxed schema error path and the different inlining in the sibling.
