# RE-001 #3914 · Upper Float formatter unwind closure

Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Review base: `87b770369a`. Component: l1-shared. Owned files: this packet
and `tests/test_l1_shared_high_float_unwind_115.py`.

## Bounded question and observations

Does the independent Float reconstruction reproduce the unwind metadata of
the outer tuple formatter and its numeric dispatch helper? Both starts are
inside this worker's inclusive upper partition. This closes a gap explicitly
left open by the [Float code packet](../RE-001-node115-l1shared-high-float/README.md).

| Target ELF VA | Body bytes | CIE bytes | FDE bytes | CFI including padding |
| --- | ---: | ---: | ---: | ---: |
| `0x44db400` | 296 | 24 | 68 | 51 |
| `0x46dc810` | 127 | 24 | 20 | 3 |

Both target FDEs reference the CIE at `0xca6ed8`. The CIE has augmentation
`zR`, code alignment 1, data alignment -8, return register 16 and
pcrel/sdata4 initial-location encoding. Neither record has an LSDA or
personality. The outer CFI describes the stack changes around formatter
calls. The dispatch helper has only three zero padding bytes after its
empty augmentation. Raw target and rebuilt records, section/file offsets,
and header entries are preserved in records.json.

## Evidence

Change types: non-ui

Proof of change: Reuses the committed independent Rust probe from the Float
packet. Two isolated builds reproduce the complete linked ELF and all
comparison records. Each build also replays the prior code verifier in its
own isolated directory, then binds every helper body, immediate reference,
literal and vtable callback to the new linked image. This checks 296-byte
outer and 127-byte scalar bodies outside emitted relocation fields. No
machine bytes or operands are patched or placed.

The std-only probe uses rustc 1.95.0, edition 2021, opt-level 3, ThinLTO,
checked overflow and `--emit-relocs`. It requires no Cargo registry and has
no allocator call; no allocator-profile equivalence is claimed. Tool versions,
commands and source/helper hashes are recorded. Neither executable is run.

CIEs and CFI compare byte for byte. FDE normalization excludes only bytes
4..8 (CIE backreference) and 8..12 (initial location). Each field is decoded
and bound independently to the exact CIE and function. Record lengths,
function extents, augmentation and every remaining byte agree. Both
`.eh_frame_hdr` entries resolve to the compared FDEs. This normalization of
metadata addresses awards no placed-code credit.

Test results: Run from repository root:

```sh
python3 -B research/work-items/RE-001-node115-l1shared-high-float-unwind/verify.py
python3 -B -O -m unittest -v tests/test_l1_shared_high_float_unwind_115.py tests/test_l1_shared_high_float_115.py
(cd research/work-items/RE-001-node115-l1shared-high-float-unwind && sha256sum -c MANIFEST.sha256)
```

Runtime logs: [offline.log](offline.log) retains the successful two-build
comparison and offline tests. Sixteen unwind mutations are rejected,
including changes to the linked ELF start pointer, CIE backreference,
header FDE pointer, record length, extent, CIE encoding and CFI, and
swapping the outer and inner records. Twenty-eight code/reference controls
reject changed operands and relocation kinds. Offline tests additionally
corrupt every unmasked FDE byte, every CIE byte and every CFI byte, reject
incorrect header/start bindings, and authenticate all recorded input hashes.

## Inferences and limits

Float and Scalar names retain the earlier packet's interpretation; the
original source definitions and inlining attributes remain unknown. This
packet closes unwind identity only for these two existing code windows.
Transitive conversion-helper references and unwind, caller-supplied writers,
component census, data layout and whole-ELF equivalence remain open. No
registry or progress input changes, no new windows and no gate changes.
The next bounded question is unwind closure for the upper integer rate
helpers at `0x5615840` and `0x5615db0`.

Repository checks: `make verify` passes and the overlap scan is empty.
`make catalogue-check` initially found a stale generated progress SVG;
`make catalogue` regenerated the output. The full `make test` run remains
incomplete and is not green: the unrelated ABCI relocation test reports
two failures because its `placed.bin` differs from rebuilt output. No ABCI
files or registry inputs are changed by this packet. The failure excerpt
is preserved in offline.log.
