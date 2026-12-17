# RE-001 / #11364 / #3929: eight DEX field-writer unwind records

Component: `dex-registry`. Worker 37. Target: Linux x86-64 node #115,
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
This packet asks whether the previously matched batch-2 HIP-3 field writers
also reproduce their unwind records. It adds no code windows or acceptance gates.

## Observations

| Existing source function | Target ELF virtual addresses | Code bytes | FDE bytes |
| --- | --- | ---: | ---: |
| `field` | `0x2ce6f90`, `0x44f8ed0`, `0x56746c0` | 591 | 144 |
| `limit` | `0x2cea920`, `0x44fbf10` | 504 | 104 |
| `asset` | `0x2ce96a0`, `0x44f7950`, `0x5676d60` | 1,245 | 156 |

Two clean offline builds reproduce all eight body bindings. Their 2,340 code
bytes agree at 2,233 raw bytes and all 2,228 bytes outside the 28 actual ELF
relocations. All decoded call/data destinations match the earlier packet's
explicit expectations. Zero bodies are raw-equal; eight are relocation-qualified.

All eight FDE ranges, all 268 CFA-program bytes (including padding), and their
24-byte `zR` CIE records agree byte for byte. All eight `.eh_frame_hdr` entries
point at the selected FDE. None has a personality or LSDA, so this packet
compares no exception tables. Repeated CIE comparisons are not eight unique CIEs.

Of 404 complete FDE bytes, 348 agree raw. Zero complete FDEs are raw-equal;
eight are equal after masking only record-relative `[4,8)` (CIE back-reference)
and `[8,12)` (PC-relative initial location). Each has raw differences at offsets
4, 5, 6, 8, 9, 10, 11. The FDE length, range, augmentation, CFA operations and
padding are preserved without normalization. No final-record padding is stripped.
The CIE back-reference is followed and the resulting CIE compared; the initial
location is bound through the object's actual `R_X86_64_PC32` relocation to the
matched function section. Target starts are authenticated against the registry
body hashes and actual FDE ranges. Address-field differences reflect relocation
and record placement, not a demonstrated stack or cleanup disagreement.

`measurements.json` retains full raw FDE/CIE hex, programs, exact raw body and FDE
difference offsets, relocation masks/destinations, symbol and object identities,
section/file offsets, target VAs and registry IDs. `checks.json` records source
and fetched main commits, tool versions and the bounded prior-coverage search.
The search checks hex and decimal target starts in main's unwind/issue packets;
it is not a claim that arbitrary differently named evidence cannot exist.

## Reproduce

From repository root, on Linux x86-64 with installed rustc 1.95.0:

```sh
python3 -B research/work-items/RE-001-i11364-w37-dex-field-unwind/replay.py
(cd research/work-items/RE-001-i11364-w37-dex-field-unwind && sha256sum -c MANIFEST.sha256)
```

Default replay authenticates pinned inputs, compiles the existing MIT Rust
`field.rs` and `caps.rs` from
`RE-007-node115-dex-registry-identity-batch-2`, compares fresh records against the
target and committed measurements, and rejects 68 corruptions. It uses the
existing `dex-registry-cgu-unwind-identity` ELF/FDE reader and batch-2 body
comparator without modifying either. `inputs.json` pins their dependencies and
all Rust/manifest inputs in the four local crates. Source files equal the fetched
main versions recorded in `checks.json`. No unlicensed inferred source is copied.

The exact command construction is in `replay.py`: `cargo +1.95.0 build --release
--offline --locked -j2 --manifest-path src/dex-registry/Cargo.toml --target-dir
<temporary>/one`; then, in the original batch-2 directory, `rustc +1.95.0
--edition=2021 -O -C overflow-checks=yes -C relocation-model=pie -C
codegen-units=16 --extern dex_registry=<temporary>/one/release/libdex_registry.rlib
-L dependency=<temporary>/one/release/deps <field.rs|caps.rs> --emit=obj --out-dir
<temporary>/one`. Cargo builds at most two jobs. Temporary outputs live inside
this packet and are removed. No compiled binary is executed, including harnesses.
`--write` regenerates measurements explicitly; default replay never updates them.

## Validation and limits

`offline.log` preserves two clean builds and identical measurements, including
object hashes. Per window, four unwind controls corrupt range, CIE, CFA program
and raw FDE tail; body controls corrupt an opcode and every relocated destination.
All 68 fail as expected. `baseline.log` records passing `make doctor` and
`make verify`, with hashes and concise tails of the full logs under `work/`.
The coordinator handles the full suite/catalogue. No inventory or literal
analysis was changed or interpreted, so `make reproduce` was not required.

Observation: this closes the unwind-comparison gap for these eight records only.
Inference: frame-program equality is consistent with their measured body equality.
Unresolved: helper implementation/behavior, data/vtable placement, integrated
linking, original source spelling and full-component identity. Existing ABI
projections remain projections. No new body reconstruction or whole-node
correctness is claimed. The next bounded question is exception-table comparison
for still-uncompared DEX collectors with landing pads.

Replay needs Git history containing `1adeb7f9141e8f00ffc700769619bc631a1c700f`. The source snapshot is extracted into a fresh directory and checked against the original input hashes before compilation. The current DEX registry and date-time codec have advanced independently. The live placement registry is still checked.

The Cargo dependency build uses a fixed exclusive temporary source directory to reproduce Rust symbol suffixes and full-object hashes. Two builds under randomly named source roots produced different hashes and suffixes. The eight body comparisons and frame bytes were unchanged. Run only one copy of this replay at once.
