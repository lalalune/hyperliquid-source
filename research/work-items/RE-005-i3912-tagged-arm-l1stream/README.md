# RE-005 / #3912 · Node #115 `action-wire` tagged `Action` arm serializers, batch 4: ValidatorL1Stream

- **Target binary**: Linux x86-64 `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- **Component**: `action-wire` (`l1/action/*`, GitHub issue `#3912`), approach B (denominator growth).
- **Question**: Batch 1 left the `validatorL1Stream` arm (`0x36ab7f0`) as a negative. Is it reproducible once the clean-room build has the node's codegen-unit placement (arm internal to the `Action::serialize` unit, rmp length writers outside it)?

## Matched (registered)

| FDE VA range (end excl.) | Size | Raw equal | Equal outside relocs | Relocs | Role |
| --- | ---: | ---: | ---: | ---: | --- |
| `0x36ab7f0..0x36ab90c` | 284 | 262/284 | 256/256 | 7 | `validatorL1Stream` payload `Serialize::serialize::<TaggedSerializer<..rmp..>>` after argument promotion, no LSDA |

- **Caller (observation)**: sole direct call at `0x36b349f` in `0x36b1600`; caller literals `"Action"` (`0x79d5a6`), `"ValidatorL1Stream"` (`0x79d689`, len 17), `"type"` (`0x45a144`), `"validatorL1Stream"` (`0x79c7f1`, len 17).
- **Body (observation)**: the function takes the payload `String` as `(ptr, len)` in `rsi`/`rdx` and the `TaggedSerializer` by pointer in `rcx` (internal function, arguments promoted); serializer at `[rcx+0x40]`; struct-map flag at `[se+0xb]` selects `0x3d4f6d0` (map length 2) or `0x3d50270` (array length 2), both out of line; in map mode the tag key `[rcx+0x20]/[rcx+0x28]` is written, then always the variant name `[rcx+0x30]/[rcx+0x38]`; key `"riskFreeRate"` (`0x79d0df`, len 12) in map mode, then the string. Writes go through `0x41c6110`. No `sret` copy to `rax`.
- **Recovered schema (inference, exercised by the driver)**: a one-field struct `{ #[serde(rename_all = "camelCase")] risk_free_rate: String }`, wire `{"type": "validatorL1Stream", "riskFreeRate": s}`. The struct name is not in the bytes (`serialize_struct` is inlined and rmp ignores it); `ValidatorL1StreamAction` is the driver's name only.

## Harness findings (observation from controlled rebuilds)

- Batch 1 built this struct in the `arms` module (external function, 292 B). Defined next to `Action`, it becomes internal and gets the node's promoted signature, but the rebuild then inlined the constant-length `rmp::encode::write_map_len`/`write_array_len` instances (575 B), because rustc had placed them in the same codegen unit.
- A stand-in `lens::put_lens` (own module) that calls both length writers moves those instances out of the `Action` unit; then this arm matches. Placing the same helper in the crate root instead moved `TaggedSerializer::serialize_struct` into the `Action` unit, where dead-argument elimination dropped the struct-name arguments and the Order arm stopped matching (336 B). The node's `cancelByCloid` arm (`0x46c9b70`) shows that pattern (no name arguments to `0x471b870`), consistent with it sharing a unit with `0x471b870`.
- `ScheduleCancelAction` (`0x44c4360`) and `OrderAction` (`0x36adf90`) are re-matched by both builds as `CROSS_CHECK` and not registered again.

## Limitations

- One FDE registered (284 B). `StartFeeTrial` `0x36ab460` and the LSDA arm `0x36a77e0` in the same unit are not matched yet.
- `rebuilt.bin` holds unlinked compiler section bytes; relocation fields are masked and their destinations verified separately (6 direct calls to FDE starts, 1 `.rodata` literal). No linked raw identity claimed. No captured binary was executed. No gate changes.

## Offline reproduction

Toolchain and locked crates as in `RE-005-i3912-tagged-arm-serializers` (`rustc 1.95.0`, sv1 lockfile, `-Copt-level=3`), plus `rmp` as a direct extern for `lens::put_lens`. Two builds give identical bodies and relocations. Negative controls: 256 non-relocation byte flips, 7 relocation shifts, 1 extent truncation and 1 `.rodata` literal mutation are rejected; caller literals are re-read from the node. Use a fresh `CARGO_TARGET_DIR` (the script requires exactly one rlib per dependency).

```bash
d=research/work-items/RE-005-i3912-tagged-arm-l1stream
bash "$d/build.sh" work/i3912/arms-l1stream-build
PYTHONDONTWRITEBYTECODE=1 python3 "$d/verify.py" --self-test --build-dir work/i3912/arms-l1stream-build
(cd "$d" && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v tests/test_action_wire_i3912_tagged_arm_l1stream_115.py
```
