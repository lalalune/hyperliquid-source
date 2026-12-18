# RE-001 / #11388 / #3929: connector override extent and operand audit

Component: foundation / hyper-fork. Worker 23; static observations, no completion gate.
Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base: `9228a69fa` (full revision in source-availability.json). Final fetch reached `1183c359e`; the target, FDE tools and referenced packets are unchanged against it (latest-main-check.json). All coordinates are ELF VAs.
Only this new packet is changed; prior branch and evidence remain untouched.

## Bounded question and findings

Can the assigned `0x17457f0` and `0x2b11c60` be treated as the same connector body when selecting a source-build probe?

No. Decoded .eh_frame ranges and complete linear instruction decoding give:

| Start | End (exclusive) | Bytes |
| --- | --- | ---: |
| 0x17457f0 | 0x17480df | 10,479 |
| 0x2b11c60 | 0x2b12b4c | 3,820 |
| 0x15aeae0 | 0x15af9cc | 3,820 |
| 0x16f6f90 | 0x16f7eb6 | 3,878 |

`0x2b11c60` and `0x15aeae0` have identical instruction boundaries and 3,475/3,820 raw-equal bytes. Masking only decoded RIP displacements and direct-call immediates gives 3,820/3,820 equal bytes. All masks are enumerated, including **34 operand sites with different referents**. This is target-to-target structural evidence, not a source build or relocation-qualified equivalence claim. Jump-table data, helper functions, exception metadata and pointed-to data remain separate obligations.

The larger `0x17457f0` directly calls `0x16f6f90` at `0x17461de`, `0x17463ae`, `0x17463d9` and `0x1746592`. It also contains its own override-format reference at `0x1746302`; the small assigned body references the same format address `0x44e4d0` at `0x2b11e0f`. Both blocks invoke the same print slot `0x64e0ae8`, request 32 bytes through `0x64df480`, copy two 16-byte chunks, and set two count registers to one. Raw instructions are in anchors.txt. The former uses r15d for one count and the latter r13d. The source-level interpretation as a single-address override comes from the existing private-forks-patch-analysis packet, while these locations are rederived here.

The formatting adapter addresses differ: `0x17457d0` and `0x2a5e310` (reference sibling `0x1598e40`). Each has a 20-byte FDE, identical first 16 bytes, and a terminal RIP-indirect jump through the same slot `0x64df720`. Raw helper bytes and slot contents are recorded. This resolves one concrete helper difference without assigning an unproven Rust type or symbol name.

Inference: prioritize the 3,820-byte body for a connector probe, then reproduce the enclosing async composition of the 10,479-byte body. Four direct calls establish composition; they do not identify the complete Rust future type.

## Source comparison blocker

The repository contains the earlier hyper-fork tracing-log harness and lockfile but no hyper 0.14.16 source tree or hyper crate archive found by the scoped search in source-availability.json. The assigned scope prohibits external cache inspection and downloading sources. A source-backed build was therefore not attempted; there are **zero newly compiled source comparisons**. No inferred private source was copied and no bytes were transplanted into executable code.

Next prerequisite: supply licensed hyper 0.14.16 and its pinned dependency closure inside the assigned repository. Then compile the override with at most two jobs and compare full extents, preserving the 34 referent differences as review obligations. The existing harness is a reference, not proof that its dependencies are available here.

## Replay and checks

From repository root:

```sh
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-001-i11388-r6w23-connector-extents/replay.py
(cd research/work-items/RE-001-i11388-r6w23-connector-extents && sha256sum -c MANIFEST.sha256)
```

`--record` regenerates measurements.json and anchors.txt; the default compares freshly derived results with those retained files. Tool versions are in measurements.json. The script authenticates the complete target SHA-256, uses the repository FDE decoder, and decodes x86-64 with Capstone detail mode. No captured program is executed. It also runs an opcode mutation control and a displacement mutation control: masking hides the latter, while the decoded operand audit detects it. These controls explicitly demonstrate why masked equality alone is insufficient.

`make doctor` and `make verify` passed; exact logs are retained. Baseline/final full suite and catalogue are delegated to the coordinator by the assignment. No inventory or literal dataset is changed or newly interpreted; this packet measures instructions and FDE extents. No registry, catalogue, shared source or acceptance-gate update is requested.

Limitations: linear disassembly is not CFG reachability; FDE extents are unwind ranges, not proof of all function boundaries. No target execution, behavior validation, full helper closure, source-build match or whole-node equivalence is claimed. The source build remains blocked as described above.
