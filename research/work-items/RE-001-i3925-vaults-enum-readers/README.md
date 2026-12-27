# RE-001 #3925 · Four vault enum readers

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component `vaults`. Initial source baseline e992f99cc2eb9860aee38629ffe98e6a337a196e.
The four relocation-only rows in the [binary inventory](../RE-001-node115-vaults-binary-inventory/README.md)
are reproducible with two typed Rust bodies. All addresses below are ELF VAs.

## Evidence

| FDE start | Reader and caller | Unplaced equality | Fields | Placed equality |
| --- | --- | ---: | ---: | ---: |
| 0x1df1b70 | VaultRelationship JSON variant, 0x2666a60 and 0x2863eb0 | 320/378 | 15 | 378/378 |
| 0x22a79f0 | optional VaultSpotMode MessagePack, 0x19e7110 | 226/242 | 4 | 242/242 |
| 0x4515ea0 | same type, 0x305e730 | 226/242 | 4 | 242/242 |
| 0x4d43240 | same type, 0x48e2380 | 226/242 | 4 | 242/242 |

The caller leads come from inventory.tsv. The verifier decodes FDE extents from .eh_frame.
The JSON path compares six-byte normal and parent names and five-byte child at
0x1df1c41..0x1df1c8e. The second load in each pair starts four bytes into the same string.
The error path passes all three names in order. The visitor slot resolves to 0x292c750
whose formatter references “variant identifier”. The three MessagePack functions load
different copies of the EOF diagnostic, VaultSpotMode and the two one-byte variants D
and U. Their calls at +0xba go to 0x17b4db0, 0x2f34960 and 0x478e840 respectively.
The middle call cannot reuse the first displacement.

The independently compiled readers use the field layout from
[the L1 reader](../RE-001-node115-l1-vault-reader/reader.rs) and the mode enum from
`src/node115-alt-trading-action-deserialize/src/vote_global.rs`. The function pointer
keeps the option decoder out of the call site. The verifier extracts the named
ThinLTO sections and validates every emitted RELA offset, kind, addend and function
name. [unlinked.hex](unlinked.hex) contains only those Rust object bytes, JSON first.
The three option windows reuse one object. For each PC32, PLT32 or GOTPCREL operand,
the signed displacement is binding + addend − field VA. Bindings are fixed inputs
observed by static disassembly of #115. No target bytes are copied into source and
no bytes are masked. [records.json](records.json) preserves all bindings, slot
resolutions and both hashes. Each single shifted binding and each changed first
opcode fails equality, 31 controls in all.

## Reproduce

Run at repository root on Linux with Rust 1.95.0 and Python with pyelftools 0.33.
Only the Rust probes are built. Neither the probes nor the captured node are run.

```sh
P=research/work-items/RE-001-i3925-vaults-enum-readers
for n in 1 2; do
  CARGO_BUILD_JOBS=2 CARGO_TARGET_DIR="$PWD/work/reader-$n" RUSTFLAGS='-Csave-temps -Csymbol-mangling-version=v0' cargo +1.95.0 build --manifest-path "$P/harness/Cargo.toml" --release --offline --locked
  python3 -B "$P/verify.py" --build "work/reader-$n"
  python3 -B "$P/typed.py" --build "work/reader-$n"
done
python3 -B "$P/verify.py"
(cd "$P" && sha256sum -c MANIFEST.sha256)
```

## Limits

Both builds reproduced 620 unlinked bytes. Equality after placement is conditional
on the stated symbol addresses. Function names are inferred from compiled symbols,
the slot destinations and FDE starts are checked, and callee semantics are outside
this comparison. The original build used serde_json
1.0.154 with discard at read.rs line 597 column 9. The revised build below
corrects this difference. Only the code reference is counted here.
No independent link, full data or unwind identity or gate
change is claimed by the reader comparison. See the registry check below for the owner
and relocation evidence used by the component audit.

## Seven record corrections

The binary inventory describes two parent writers labelled CStakingPtc and five
mode readers labelled Side in earlier builds. [typed.py](typed.py) verifies the
following independent rebuilds, preserving the earlier records as history.

| FDE starts | Rust section | Compiled size per copy | Number of fields per copy |
| --- | --- | ---: | ---: |
| 0x276ef80, 0x36cb530 | ParentVaultState, JSON PrettyFormatter | 573 | 14 |
| 0x2861470, 0x44403d0, 0x4d61060 | VaultSpotMode, MessagePack visit_enum | 341 | 2 |
| 0x28bb610, 0x44a7ec0 | VaultSpotMode, JSON StrRead | 641 | 15 |

The two writers both pass mptc then ptc, with lengths four and three, and
advance the input by eight. The [amount reader](../RE-010-i3925-vaults-ntl-json/README.md)
supports UsdcNtl. Its transparent u64 representation here models the writer
argument. The 573 bytes alone cannot distinguish equal-layout quantities.
The mode visitors call the three any_inner instances identified in the inventory.
The JSON functions call the unit and object variant readers. The verifier checks
both references to the same D,U table per copy. A trial SliceRead build also
emitted 641 bytes but had 0x38 and 0x39 instead of 0x48 and 0x49 at body offsets
182, 189, 202, 323, 358, 365, 379 and 521. StrRead accounts for the extra
16 bytes of input state with the raw_value feature.

[typed.json](typed.json) records offset, relocation kind, addend, symbol
description and destination for each field. [typed.log](typed.log) records both
clean builds. The 64 fixed bindings reproduce 3,451 bytes across seven windows,
including the external memcpy slot and the unwind PLT stub. All 71 negative
controls failed equality as expected. These are conditional placements. This
comparison preserves the historical registry candidates. The seven rows here
come from the Side and CStakingPtc labels. The separate seven rows listed in
the operand audit concern sequence readers and a relationship writer.

## JSON error callees

Following the [operand audit](../RE-001-node115-vaults-operand-content/README.md),
the harness now uses the vendored serde_json 1.0.152 and memchr 2.8.2. The
eleven original unlinked reader, writer and visitor bodies are unchanged.
Against the earlier serde_json 1.0.154 and memchr 2.8.3 build both StrRead
error functions had 207 bytes and the discard line was 597. The revised
build matches the four callee extents, and both JSON input locations match
line and column (570,9 and 580,59). The verifier follows the emitted symbols
to their Location sections, including the imported peek position record.
Directory prefixes are outside the comparison.

| Callee | First copy | Second copy | Bytes per copy | Fields per copy |
| --- | --- | --- | ---: | ---: |
| peek_error | 0x1d75420 | 0x3ef1a90 | 102 | 7 |
| error | 0x1d77b20 | 0x3ef3450 | 71 | 5 |

[typed.hex](typed.hex) stores the two unplaced error helpers followed by
the three unplaced bodies in the record corrections table. These additional
346 bytes use 24 placements and 28 negative controls. The callee windows are
dependency comparisons. The shared position_of_index, syntax, ErrorCode drop
and panic targets are checked for address and boundary only. Full operand
content, unwind and registry reconciliation remain separate.

## Registering the four reader windows

[registry.py](registry.py) rebuilds the 1,104-byte placement from the unlinked
Rust object bodies and the 27 fixed symbol bindings. It checks that each
earlier body in the registry still hashes to the prior candidate and is
identical to the unlinked reader section. It then verifies the placed body
slice, target hash, owner and evidence pins in the live registry. Each prior
candidate retains its original relocation table. The reader at 0x1df1b70
moves from foundation/vendored-crates to vaults under R1 on the evidence
of the complete variant table. The move is recorded in moved-windows.tsv.
The three option readers already belong to vaults in agreed-vaults-moves.tsv.

Run `python3 -B "$P/registry.py"` after the build checks above. Use
`--emit` to regenerate placed.bin before registration. The equality applies
only to these four code windows, subject to the placement assumptions above.

## RE-001 #3925 · Copy registry validation at b14743e9c16

The registry check must reach the differing-callee reader
`node115-dcopy-4515ea0` after the strict-copy group. It stopped first
at 0x3d1df90 because an archived source has an explicit length but no
window endpoints. Python evaluated the missing endpoint fallback even
with that length present. The source reader now calculates a fallback
only when the length is absent.

The next stop was 0x415a7e0. In 33 strict copies an equal body has been
placed in a different file, with the same evidence path. Their original
source and mask pointers are still in prior_candidate. Before comparing
these pointers with the frozen records, the check requires the new file
to be pinned and both bodies to be byte-for-byte equal to each other
and the target. No records or registry ownership changed in this check.

[Offline test output](copies.log) covers both groups and all four vault
reader placements. Run from the root with Python 3.14.

```sh
python3 -B tools/run_tests.py --only tests/test_exact_copy_registration_115.py
python3 -B research/work-items/RE-001-i3925-vaults-enum-readers/registry.py
```
