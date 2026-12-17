# RE-001 / #11364 / #3929: EVM transaction-type visitor unwind records

Component: `evm`, worker 34. Target: Linux x86-64 node #115,
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Question: do freshly rebuilt EvmTxType string visitors reproduce the unwind
records of their five registered target bodies?

Source checkout: `877aedca7f6ada94ed5eb0b8389fe91325e54613`.
Fetched reference: `5978c354e7b99cf9945660656bae326472edcff3` (`origin/main`).
The source crate, EVM registry shard and reused frame/object readers have no
difference between these revisions. An address search of 148 JSON/Python/Markdown
files in origin/main packets whose paths contain `unwind`, `lsda` or `i11364`
found none of these five addresses (hex or decimal). This is a bounded prior-work
search, not proof that every possible spelling or packet has been searched.
Only this new packet is edited; no registry, source, catalogue or gate changes.

## Reproduce

From repository root on Linux x86-64, offline, using the pinned installed Rust:

```sh
python3 -B research/work-items/RE-001-i11364-w34-evm-tx-type-unwind/replay.py
(cd research/work-items/RE-001-i11364-w34-evm-tx-type-unwind && sha256sum -c MANIFEST.sha256)
```

Default replay performs two sequential fresh builds, compares the complete
objects for determinism, authenticates the target, checks every binding and
control, and requires equality with measurements.json. It writes only ignored
`work/w34/census.o`. `--write` regenerates measurements explicitly. No target or
compiled program is executed. No cargo dependency download is needed; one build
job runs at a time. `measurements.json` records exact compiler arguments,
compiler/Python/binutils versions, object digest and source/reader input hashes.

The existing MIT independent Rust is
`src/node115-first-party-byte-census/src/lib.rs` and its four modules. This uses
the established EVM visitor implementation, not inferred source copied from a
decompiler. Existing packet readers are imported without running their main
programs. No shared reader is modified. The earlier body and attribution evidence
is in `evm-tx-type-name-codec-115`, `RE-001-node115-first-party-byte-census`, and
`RE-008-alt-selector-tables`.

## Evidence

All addresses below are ELF VAs, not runtime or rebased disassembler addresses.
Each target body has the exact registry digest and complete FDE extent. The
compiled symbol, section, body bytes, relocation offsets/types/addends and
symbol sections are recorded for each binding. The FDE is selected using the
object's R_X86_64_PC32 initial-location relocation to that function section;
its section offset and target VA/file offset are retained.

| Visitor | Target start | Extent | Target FDE VA |
| --- | --- | ---: | --- |
| RMP | 0x22dc290 | 181 | 0xcf9bcc |
| RMP | 0x44458a0 | 181 | 0xeba858 |
| RMP | 0x5ae3fc0 | 181 | 0xfcb8a4 |
| JSON | 0x22dde20 | 203 | 0xcf9d08 |
| JSON | 0x4445960 | 203 | 0xeba874 |

Observed: all five bodies (949 bytes) agree outside two four-byte relocation
fields per function. These are PC32 constant-pool references and PLT32 error
helper calls. Their exact offsets and differing byte positions are retained;
this packet does not resolve the helper bodies or claim raw code equality.
Raw target/compiled code and FDE/CIE records are preserved as compact hex.

Observed: 0/5 FDEs are raw equal; 5/5 (140 total bytes) are normalized equal.
For each record raw differences occur only at offsets 4, 5, 6, 8, 9, 10, 11.
Normalization clears exactly bytes [4,12): the CIE backward pointer and
PC-relative function address. It preserves record length, function range,
augmentation length, every CFI instruction and padding byte. The masked fields
are independently checked by resolving the target CIE/function and object
relocation, then comparing CIE bytes and bound function extents. This is
relocation normalization, not a change to compiler output.

Observed: all five reference the same raw-equal 24-byte `zR` CIE (target VA
0xca6ed8). The CIE uses pcrel/sdata4 FDE addresses, CFA RSP+8 and saved RIP at
CFA-8. There is no personality or LSDA encoding; all FDE augmentation lengths
are zero. Thus zero LSDA records are claimed. All five `.eh_frame_hdr` entries
point to the selected FDE. The RMP and JSON visitors have two distinct CFI
programs, each agreeing byte for byte including padding.

Inference: there is no frame-layout or CFI discrepancy in this bounded sample.
The observed differences are the expected object-versus-linked address fields.
This is not evidence about unmeasured EVM functions or the whole ELF.

## Validation and limits

`offline.log` records the default fresh-build replay. The manifest is checked separately.
`validation.json` records baseline make doctor/verify results and provenance.
The baseline verified 9,661 packet manifests and 70,607 entries; one existing
grandfathered row has no committed file. Doctor reports Ghidra unavailable;
this work uses static ELF parsing and compilation and does not require Ghidra.

Twenty corruption checks reject one changed FDE tail byte, one changed range
byte, one truncated FDE, and one changed unmasked opcode per binding. The FDE
checks retain address normalization, so the controls cannot pass through the
address mask. Two independent compiler invocations produce identical objects.
This packet adds five unwind comparisons for already counted code, no new code
coverage and no component acceptance gate. The coordinator owns the final full
suite/catalogue run. No inventory or literal analysis was changed or interpreted,
so make reproduce was not required.

Remaining unknowns: error-helper and constant-pool closure are not re-proven
here; no landing-pad, LSDA action/type table, indirect-call, vtable, runtime or
whole-node equivalence is claimed. Next question: compare an EVM body with a
nonempty LSDA using an existing rebuildable harness, retaining typed action and
personality resolution rather than masking them.
