# Foundation short-string packer and panic edges in node #115

Issue #3906, RE-001 / RE-002. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All target addresses are link-time ELF virtual addresses. Source baseline
`5c172ae11f28fd012e8ada338e0b5c744a707ced`. The
[69-window comparison](../RE-001-node115-foundation-byte-matches/README.md)
used a separate Rust probe and masked five relocation operands in the packer.
This packet checks what the actual `node115-base` crate emits for those five
operands, which data each names, and which unwind rules cover the function.

## Findings

The source-built packer covers the entire indexed FDE at
`0x15472b0..0x1547309`. Of its 89 linked target bytes, 69 equal the
relocatable object directly. The other 20 occupy exactly five four-byte
PC-relative fields with ELF addend −4. The source relocations and target
destinations are checked individually.

| Operand offset | Source relocation | Linked #115 destination |
| --- | --- | --- |
| +0x18 | GOTPCREL to the packer | Slot 0x64e0fe0 resolves back to 0x15472b0 |
| +0x3c | PC32 to bounds panic location | 0x63fdc68, filename pointer → 0x435643 |
| +0x48 | GOTPCREL to panic_bounds_check | Slot 0x64df620 → 0x1680cbf |
| +0x4f | PC32 to multiplication panic location | 0x63fdc80, filename pointer → 0x435643 |
| +0x55 | GOTPCREL to panic_const_mul_overflow | Slot 0x64df870 → 0x1681dc0 |

**The panic data differs.** The bounds and multiply locations in the crate
resolve to `src/short_string.rs`, line 21, columns 16 and 30. The two original
records resolve to `base/src/short_string.rs`, line 52, columns 9 and 28.
Masking the two displacement fields alone conceals both differences.

The packer's 24-byte CIE matches raw. Its 28-byte FDE agrees in length,
covered range, augmentation and every CFA instruction. The object and target
encode different CIE distances and initial PCs, which occupy FDE bytes
4..12. Association is checked through the source `.rela.eh_frame` symbol
and the target's indexed FDE at 0xcb5d38. For example, the saved RBX rule
takes effect one byte after entry. The CFA offset returns to 8 at +0x38 and
to 16 at +0x39 on the cold path.

An independent build of the licensed Rust 1.95.0 core source supplies the
two complete panic helpers. The following counts compare their relocatable
object bytes directly with the target. All differences are in checked
four-byte relocation operands.

| Indexed target extent | Rebuilt helper | Raw equal | Confirmed data and outgoing edges |
| --- | --- | --- | --- |
| 0x1680cbf..0x1680cfc | panic_bounds_check | 49/61 | All 55 format-template bytes at 0x4400ef, integer Display at 0x1689420, panic_fmt at 0x1680e80 |
| 0x1681dc0..0x1681dd9 | panic_const_mul_overflow | 17/25 | All 33 message bytes at 0x46eaf9 and panic_fmt at 0x1680e80 |

The bounds helper confirms the corresponding [core diagnostics source
comparison](../RE-002-node115-core-diagnostics-source/README.md).
The new comparison follows both callers through their GOT entries and
compares each rebuilt diagnostic payload with the referenced bytes. The
outgoing edge names come from source-object symbols. The target ELF supplies
the destinations and their bytes.

## Reproduce

Use Linux x86-64, Cargo/rustc 1.95.0 (59807616e1fa2540724bfbac14d7976d7e4a3860),
Python 3.14.8, llvm-readobj 23.1.3 and GNU ar 2.47, as in this run.
Use the [existing source-cache procedure](../RE-002-node115-umodti3-source-build/README.md#reproduce).
The cache must contain the Rust 1.95.0 source archive with SHA-256
`67b09138c8db96afc4bbfc69ea771ac9a091fd777698acb43f6dfd9fb7dea363`
and the Cargo index/archives needed by its lockfile under `cargo/`.
With the provisioned cache, all builds below run offline. Run the following commands from the repository root.

```sh
p=research/work-items/RE-001-node115-shortstring-object-closure
python3 -B "$p/verify.py" work/issue-3906/core-input > work/shortstring-closure.json
diff -u "$p/results.json" work/shortstring-closure.json
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The normal crate is built with its lockfile, release optimization,
`-C overflow-checks=yes` and one codegen unit. Core uses the prior diagnostic
packet's single-codegen-unit, frame-pointer build recipe. [Raw bodies,
relocations, location records, CFI and control outcomes](results.json)
are retained. Flipping an unmasked opcode, redirecting the self-call,
mutating the CIE return register or changing the FDE CFA offset invalidates
its respective comparison. The verifier reads the capture as a file.

## Remaining scope

The source location mismatch is observable if panic location data is
reported. This packet does not establish the full panic runtime, formatting
callee identities, final link layout, all callers, or component-wide
coverage. It contributes no additional first-party window to the
denominator. The Foundation identity gate stays open.
