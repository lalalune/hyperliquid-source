# RE-010 · Node #115 `action-wire` `DelayedAction` MessagePack and JSON Deserializers

- **Target binary:** `artifacts/node/115/hl-node` (Linux x86-64)
- **Target SHA-256:** `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Component:** `action-wire` (Issue #3912)
- **Claim status:** Verified byte-window reconstruction of five complete `.eh_frame` FDEs (`36,745` bytes total) with zero differences outside explicit relocation fields and full negative controls. No gate change yet.

## Matched Functions

| Start VA | End VA | Size (B) | Raw-Equal | Fixed-Equal | Relocs | Function |
| --- | --- | ---: | ---: | ---: | ---: | --- |
| `0x18edd30` | `0x18f0390` | 9,824 | 9,242 | 9,216/9,216 | 152 | `DelayedAction` MessagePack `Deserializer::any_inner` (copy 1) |
| `0x31ed0f0` | `0x31ef750` | 9,824 | 9,232 | 9,216/9,216 | 152 | `DelayedAction` MessagePack `Deserializer::any_inner` (copy 2) |
| `0x4acfff0` | `0x4ad2650` | 9,824 | 9,242 | 9,216/9,216 | 152 | `DelayedAction` MessagePack `Deserializer::any_inner` (copy 3) |
| `0x2f98810` | `0x2f98cc9` | 1,209 | 1,085 | 1,077/1,077 | 33 | `DelayedAction` MessagePack `Visitor::visit_seq` |
| `0x1f5ab90` | `0x1f5c340` | 6,064 | 5,535 | 5,504/5,504 | 140 | `DelayedAction` JSON `StrRead` `Deserializer::deserialize_struct` |
| **Total** | | **36,745** | **34,336** | **34,229/34,229** | **629** | **5 complete FDEs** |

## Method & Sources

All Rust models are independently authored and compiled offline with Linux x86-64 `rustc 1.95.0` ThinLTO against the repository vendored crates (`serde 1.0.229`, `rmp-serde 1.3.0`, `serde_json 1.0.152`, `tikv-jemallocator 0.6.0`, `node115-alt-trading-action-deserialize`). The captured `hl-node` binary is read as data only and never executed.

- `da_lib.rs` + `da_bin.rs`: two-crate `rlib` + ThinLTO binary build (`-Ccodegen-units=16`) modeling the 328-byte `DelayedAction` struct (`user: User`, `action: Action`, `id: DelayedActionId`, `is_frontend: bool`, `expires_after: Option<ExpiresAfter>`, `broadcaster: DelayedActionBroadcaster`). Splitting the library and binary crates reproduces the four GOT-indirect `rmp_serde::decode::any_num` calls and preserves the `allow_bytes` argument to `any_inner`, matching all three 9,824-byte MessagePack `any_inner` copies and the 1,209-byte `visit_seq` body with zero non-relocation byte differences.
- `json_driver.rs`: 10-CGU ThinLTO build with `DropsIoError` placed in the `DelayedAction` unit, reproducing the 6,064-byte JSON `StrRead` `deserialize_struct` body at `0x1f5ab90` with zero non-relocation byte differences.

Two independent fresh builds (`work/agy-wire-b1/out1` and `out2`) produce byte-identical `bodies.bin`.

## Reproduce & Verify

```sh
bash research/work-items/RE-010-node115-agy-wire-delayed-action/build.sh work/agy-wire-b1-repro work/agy-deps
python3 -B research/work-items/RE-010-node115-agy-wire-delayed-action/verify.py --check
python3 -B -m unittest tests.test_agy_wire_delayed_action_115 -v
(cd research/work-items/RE-010-node115-agy-wire-delayed-action && sha256sum -c MANIFEST.sha256)
```
