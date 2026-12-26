# RE-011 node #115: clean-room Rust 1.95.0 reconstruction of the final 2 missing `bridge` callees (`0x3968880` & `0x396d0a0`)

- **Target**: Linux x86-64 node #115 (`artifacts/node/115/hl-node`), SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (parsed statically as data; never executed).
- **Compiler**: `rustc 1.95.0 (59807616e 2026-04-14)`, `release (opt-level=3, overflow-checks=true, lto=thin, codegen-units=3)`, zero custom LLVM flags, zero crate patches, `0` `registry+`/`source =` entries in `harness/Cargo.lock`.
- **Scope**: Reconstructs the final two previously unregistered code destinations of `bridge` (`RE-011-i3917-bridge-identity-closure`, Point 4) — the `serde 1.0.229` `ContentDeserializer<E>::deserialize_seq` instantiations for `BTreeSet<ValidatorProfile>` called by `BridgeValidatorSet` decoders `0x3a346d0` (`serde_json`) and `0x3a8a1f0` (`rmp_serde`).

## Compiler & CGU Mechanism

Unlike their three cross-crate siblings (`0x1feaa10`, `0x1fe9080`, `0x5694860`), `0x3968880` (`sub $0x1c8, %rsp`) and `0x396d0a0` (`sub $0x238, %rsp`) are instantiated in the same crate and codegen unit as `ValidatorProfile::try_from` (`0x3b2c7e0`), allowing LLVM `FunctionAttrs` to infer `readonly captures(none)` on the `String` parameter while still emitting a GOT call (`R_X86_64_GOTPCREL`), eliminating the 24-byte `String` temporary copy (`-0x20` stack frame) while keeping `Error::custom`, `BTreeMap::insert`, `BTreeMap::drop`, and `IntoIter::drop` external to the CGU.

## Matched Functions

| Target VA | Range | Bytes | Format | Non-Reloc Diffs | Audited Relocs | Raw-Equal (`placed.bin`) | Unwind (`unwind_compare_115.py`) |
| --- | --- | ---: | --- | ---: | ---: | --- | --- |
| `0x3968880` | `0x3968880..0x3968c01` | 897 | `serde_json` | 0 | 20 | 897/897 B | `equal` (`range`/`cfa`/`cie`/`personality`/`lsda`/`types`) |
| `0x396d0a0` | `0x396d0a0..0x396d4ab` | 1,035 | `rmp_serde` | 0 | 20 | 1,035/1,035 B | `equal` (`range`/`cfa`/`cie`/`personality`/`lsda`/`types`) |
| **Total** | — | **1,932** | — | **0** | **40** | **1,932/1,932 B** | **2/2 `equal`** |

## Reproduce

```sh
cd research/work-items/RE-011-node115-agy-bridge-bvs-callees
sha256sum -c MANIFEST.sha256
python3 -B verify.py --rebuild --self-test
```
