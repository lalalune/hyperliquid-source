# RE-002 node #115: Result drop-glue attribution for Bridge2 and HyperEvm

- Component ID: `foundation` is the registry research allocation only; both windows remain `dependency: rust-core`.
- Target release and full SHA-256: Linux x86-64 node #115, `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: packet prepared on branch `codex/node115-result-drop-glue` from `2df19b9c77d87f27e65a5a380aafc291cee2279c`; compiler inputs are the complete harnesses and lockfiles in this packet.
- Claim status: target-byte and relocation observations are verified; Rust source attribution is a compile-only candidate match, not target execution proof or whole-node equivalence.
- Scope included: the two 66-byte `Result<T, rmp_serde::decode::Error>` drop wrappers at `0x18aaa40` and `0x18854b0`, their identified payload destructors, and four linked references per wrapper.
- Scope excluded: first-party ownership, component or milestone completion, other drop-glue shapes, runtime behavior, and the fourteen still-unresolved tag-2 payload attributions.

## Reproduce

From the repository root, using only the Python standard library:

```sh
python3 -B -m unittest -v tests/test_result_drop_glue_115.py
python3 research/work-items/RE-002-node115-result-drop-glue/verify.py
(cd research/work-items/RE-002-node115-result-drop-glue && sha256sum -c MANIFEST.sha256)
```

`verify.py` authenticates the complete target, retained objects, registry evidence pins, archived census/body inputs, and every packet file. It parses ELF64 little-endian sections, extended section counts and symbol indexes, static/dynamic symbols, RELA records, and VA mappings directly. It does not import repository ELF helpers or third-party modules. Analysis is static and offline; no target, retained object, harness, or other native code is executed.

The original compiler provenance recorded in `comparison.json` is Rust/Cargo 1.95.0, Linux x86-64, release opt-level 3, overflow checks, ThinLTO, `-C save-temps -C symbol-mangling-version=v0`, and the vendored patches in the two root Cargo manifests. The original source-object hashes are:

- `retained/bridge.rcgu.o`: `db52f2e356a4619e0d5fafe65e5dd949d016af95f1e73fa0ef714addcd77d12d`.
- `retained/hyperevm.rcgu.o`: `3d7f08c515792a21fb666419b806dfe9afc5cfc0e0245294fdd639dbb43cc155`.

The lockfile hashes are `525596ec88fa82dad90a61ce18add2a807962a0f58105e700c9113d4bea86f4d` (Bridge) and `f7c110f25781595d3ddb244db98a0feb32d7906fb5752a9a2149225578f514ad` (HyperEvm). `allocator-shim.json` preserves the original manifest-before/after hashes and declaration-source hashes. The shim contains declarations only (`native_code: false`) and was needed for the original compile-only environment lacking `x86_64-linux-gnu-gcc`.

This packet did **not** perform a fresh rebuild, install or fetch dependencies, initialize submodules, or run a full node build. `build.sh` is an optional later compile-only reproduction entry point: it requires an already installed Linux x86-64 Rust/Cargo 1.95.0 toolchain, uses `cargo +1.95.0 build --release --offline --locked`, and writes temporary output under ignored `work/`. It was not run for this packet. A fresh two-build reproducibility result is not yet measured.

For deterministic regeneration after authenticated inputs are already in place, `verify.py --write` rewrites `bodies.bin` and `replay.json`; `verify.py --write-manifest` first verifies the saved replay and then rewrites the manifest. Neither mode compiles or executes native code.

## Evidence

All addresses are target virtual addresses. Both complete 66-byte wrapper FDE extents were already registered exactly once as `node115-i3929-hse3-18aaa40` and `node115-i3929-hse3-18854b0`. Their canonical source records now share the 66-byte `bodies.bin` at offset zero and point to `comparison.json` for the exact relocation definitions. Their prior candidates are unchanged. The payload extents were also already registered exactly once as `node115-alt-decode7-189d770` and `node115-alt-decode4-18a8830`; this packet does not add duplicate payload windows or change the dependency shard.

Each wrapper has exactly four unbound, zero-filled, four-byte source relocation fields:

| Offset | Kind | Addend | Resolved role |
|---:|---:|---:|---|
| 5 | PLT32 / 4 | -4 | payload destructor section |
| 22 | PC32 / 2 | -4 | seven-entry switch-table section |
| 40 | PLT32 / 4 | -4 | monomorphized `std::io::Error` destructor |
| 61 | GOTPCREL / 9 | -4 | `_rjem_sdallocx` |

The first two source symbols are section symbols with empty symbol names. `replay.json` additionally records their resolved source section names, including the payload `.text` and wrapper-specific `.rodata` sections. Target wrapper byte 2 is 2. For both wrappers:

- the IO call resolves to `0x189e140` in `.text`;
- the GOT reference resolves to slot `0x64df4a0` in `.got`, whose raw qword is zero;
- the slot has a `.rela.dyn` RELATIVE relocation (kind 8), empty symbol, and addend/destination `0x635de30`;
- the seven switch destinations have wrapper-local offsets `[35, 35, 65, 65, 65, 44, 44]`.

Bridge resolves its payload to `0x189d770` and table to `0x4b0a48`; HyperEvm resolves its payload to `0x18a8830` and table to `0x4adc84`. The exact signed table entries and all destination VAs are preserved in both JSON records. Payload source bytes and relocation definitions are independently checked against the pinned `RE-008-alt-global-votes` and `RE-011-alt-evm-decoders` census/body archives.

`comparison.json` is the sanitized original compiler comparison; only absolute paths were translated to repository-relative target, retained-object, and census paths. `replay.json` is independently generated from the retained objects and target. The original HyperEvm compiler scan counted two identical payload sections across its full target directory; only the selected object is retained, so replay requires one local variant and preserves that original count as provenance rather than claiming a fresh two-section observation.

## Implementation and comparison

Normalization masks exactly the recorded four-byte relocation fields, with no other byte normalization. Raw unequal bytes and relocation-qualified equality are reported separately.

| Type | Function | Length | Raw equal | Relocation bytes | Equal outside relocations |
|---|---|---:|---:|---:|---:|
| Bridge2 | Result wrapper | 66 | 50 | 16 | 50 / 50 |
| Bridge2 | payload destructor | 554 | 471 | 88 (22 fields) | 466 / 466 |
| HyperEvm | Result wrapper | 66 | 52 | 16 | 50 / 50 |
| HyperEvm | payload destructor | 995 | 892 | 112 (28 fields) | 883 / 883 |

All four raw function comparisons are not byte-identical because linked displacements differ. All bytes outside the exact relocation masks agree. Masked source mutations still fail the independent source SHA-256 authentication.

`tests/test_result_drop_glue_115.py` imports `verify.py`, performs one complete replay, and exercises negative controls for every target and source wrapper byte, every relocation definition, redirected displacements, every switch-table byte, GOT raw/addend bytes, malformed and truncated ELF inputs, bad hashes, manifest tampering, duplicate/missing registry entries, archive corruption, and original-comparison corruption. A synthetic ELF covers extended section counts; actual objects and the target cover symbols and RELA parsing.

## Results and limitations

Both bounded cases pass static relocation-qualified comparison and destination closure. Registry byte totals and component/gate status are unchanged: the existing wrappers receive stronger source/evidence/relocation provenance, not additional denominator credit. No first-party ownership, full-node build, binary-equivalence, component-equivalence, or milestone gate is claimed. Fourteen other tag-2 payload attributions remain unresolved.

No fresh compiler reproduction or target execution was performed for this packet. The next bounded question is whether any of the fourteen remaining tag-2 payload candidates can be tied to an already catalogued payload by the same retained-object and destination-closure method. Parent review and replay remain required before publication.
