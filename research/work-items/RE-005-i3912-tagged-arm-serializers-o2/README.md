# RE-005 / #3912 · Node #115 `action-wire` tagged `Action` arm serializers, batch 2 (opt-level=2 harness): ReserveRequestWeight

- **Target binary**: Linux x86-64 `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- **Component**: `action-wire` (`l1/action/*`, GitHub issue `#3912`), approach B (denominator growth).
- **Question**: Does a clean-room serde-derived arm struct reproduce the node's `ReserveRequestWeight` arm serializer under `TaggedSerializer<&mut rmp_serde::Serializer<..>>` with zero non-relocation byte differences, and what codegen setting separates it from the opt-level=3 negatives of batch 1?

## Matched (registered)

| FDE VA range (end excl.) | Size | Raw equal | Equal outside relocs | Relocs | Role |
| --- | ---: | ---: | ---: | ---: | --- |
| `0x3c22740..0x3c22879` | 313 | 283/313 | 277/277 | 9 | `<ReserveRequestWeightAction as Serialize>::serialize::<TaggedSerializer<..rmp..>>`, no LSDA |

- **Caller (observation)**: sole direct call at `0x36b1b09` inside the 92-variant rmp `Action::serialize` `0x36b1600`; caller literals `"Action"` (`0x79d5a6`), `"ReserveRequestWeight"` (`0x79d8c2`, len 20), `"type"` (`0x45a144`), `"reserveRequestWeight"` (`0x79ca30`, len 20).
- **Body (observation)**: field count `1 + byte[self+8]` passed to the out-of-line `TaggedSerializer::serialize_struct` `0x471b870` with struct name `"ReserveRequestWeightAction"` (`0x7bbd6d`, len 0x1a); key `"weight"` (struct-map mode only, `0x41c6110`) then the `u64` at `self+0` through `0x3d517e0`; if `byte[self+8] != 0`, key `"destination"` then the 20 bytes at `self+9` hex-formatted into a zeroed 42-byte stack buffer by the GOT call (slot `0x64e4d08` -> `0x2eabb50`, already registered as `node115-vendor-2eabb50`) with `(buf, 42, bytes, 20, false)`, i.e. `impl_serde::serialize::to_hex_raw`, and written with `0x41c6110`.
- **Recovered schema (inference, exercised by the driver)**: `ReserveRequestWeightAction { weight: u64, #[serde(skip_serializing_if = "Option::is_none")] destination: Option<H160> }` with `H160` from `ethers-core`/`primitive-types` (`impl-serde`), wire `{"type": "reserveRequestWeight", "weight": w}` plus optional `"destination": "0x..40 hex.."`.

## Codegen finding (observation from controlled rebuilds)

The same driver at `-Copt-level=3` (batch-1 flags) compiles this arm to 316 B: LLVM inlines `SerializeStruct::serialize_field` with scoped-`noalias` metadata for `&self.weight` and hoists the `u64` load above the key write, which costs one more callee-saved register. At `-Copt-level=2` the load stays after the key write as in the node, and the body matches. `ScheduleCancelAction` (`0x44c4360`, registered by batch 1) matches under both opt-levels; this build re-checks it as `CROSS_CHECK` without registering it again. Removing `noalias` from `self` (non-`Freeze` field) at opt-level=3 did not change the hoist. Building against `serde 1.0.229`/`serde_core` (the foundation rmp census lockfile) instead of sv1 `serde 1.0.217` did not change any arm size. The opt-level=2 result is a harness setting that reproduces these bytes; it is **not** a claim about the original build flags.

## Negative results at opt-level=2 (not registered)

| FDE | Size | Variant | Tried | Rebuilt | Difference |
| --- | ---: | --- | --- | ---: | --- |
| `0x3c24f70` | 495 | `cancel` | `CancelAction { cancels: UnvalidatedCollection<T>, #[serde(skip_serializing_if = "is_false")] f: bool }` | 478 | node computes the field count as `2 - (byte < 1)` (`cmp/sbb`, no 0/1 range known) where the rebuild uses `byte + 1`; node calls `Marker::to_u8` `0x3d52310` by value (`edi = 0xc3`), rebuild passes `&Marker` (opt 2) or folds it (opt 3) |
| `0x421b980` | 495 | `batchModify` | same shape, field `a` | 478 | same as `cancel` |
| `0x46ab490`, `0x46d72c0`, String arms of batch 1 | 201..284 | | batch-1 structs | 80..188 | at opt 2 the rebuild inlines `serialize_struct`; the node arms inline it differently (serializer read from `[TaggedSerializer+0x40]`, map/array length through `0x3d4f6d0`/`0x3d50270`) |

Layout facts for `cancel`/`batchModify` (observation): `UnvalidatedCollection` newtype at `self+0` serialized by out-of-line `serialize_newtype_struct` (`0x41a2190` / `0x41a10a0`, registered under `foundation`), a flag byte at `self+0x18` gating a constant `true` under keys `f` / `a`. The flag's type is unresolved.

## Limitations

- One FDE registered (313 B). About 83 arm serializers under `0x36b1600` remain unregistered.
- `rebuilt.bin` holds unlinked compiler section bytes; relocation fields are masked and their destinations verified separately (5 direct calls to FDE starts, 3 `.rodata` literals, 1 GOT slot with its `R_X86_64_RELATIVE` target). No linked raw identity claimed. No captured binary was executed. No gate changes.
- The arm and `Filler*` structs share one module as in batch 1; `Filler*` are stand-ins with no schema claim.

## Offline reproduction

Toolchain and locked crates as in `RE-005-i3912-tagged-arm-serializers` (`rustc 1.95.0`, sv1 lockfile), only `-Copt-level=2` for the driver crate. Two builds give identical bodies and relocations. Negative controls: 277 non-relocation byte flips, 9 relocation shifts, 1 extent truncation and 3 `.rodata` literal mutations are rejected; caller literals are re-read from the node. Use a fresh `CARGO_TARGET_DIR` (the script requires exactly one rlib per dependency).

```bash
d=research/work-items/RE-005-i3912-tagged-arm-serializers-o2
bash "$d/build.sh" work/i3912/arms-o2-build
PYTHONDONTWRITEBYTECODE=1 python3 "$d/verify.py" --self-test --build-dir work/i3912/arms-o2-build
(cd "$d" && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v tests/test_action_wire_i3912_tagged_arm_serializers_o2_115.py
```
