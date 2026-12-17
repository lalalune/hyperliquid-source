# RE-005 / #3912 · Node #115 `action-wire` tagged `Action` arm serializers (batch 1: ScheduleCancel)

- **Target binary**: Linux x86-64 `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- **Component**: `action-wire` (`l1/action/*`, GitHub issue `#3912`), approach B (denominator growth).
- **Question**: Which of the 86 unregistered direct callees of the 92-variant rmp `Action::serialize` (`0x36b1600..0x36b3f7d`) are reproducible as serde-derived arm-struct serializers monomorphized for `TaggedSerializer<&mut rmp_serde::Serializer<..>>`, with zero non-relocation byte differences?

## Census input (observation)

A linear disassembly of `0x36b1600` finds 87 distinct direct `call`/`jmp` targets that are exact `.text` FDE starts; before this packet one was registered (`0x3c26bf0`, the MultiSig arm, packet `RE-005-i3912-multisig-tagged-rmp`) and 86 were not. Before each arm call the caller stores `type_ident = "Action"`, `variant_ident`, `tag = "type"` and `variant_name` on its stack (serde `TaggedSerializer` field order), so every arm is bound to its wire variant name by the caller bytes.

## Matched (registered)

| FDE VA range (end excl.) | Size | Raw equal | Equal outside relocs | Relocs | Role |
| --- | ---: | ---: | ---: | ---: | --- |
| `0x44c4360..0x44c441e` | 190 | 171/190 | 170/170 | 5 | `<ScheduleCancelAction as Serialize>::serialize::<TaggedSerializer<..rmp..>>`, no LSDA |

- **Caller**: sole direct call at `0x36b3173` (inside `0x36b1600`); caller literals `"Action"` (`0x79d5a6`), `"ScheduleCancel"` (`0x79d654`, len 14), `"type"` (`0x45a144`), `"scheduleCancel"` (`0x79c7c6`, len 14).
- **Body**: field count is the `Option` discriminant word at `self+0` (`mov r8, [rsi]`), i.e. `skip_serializing_if = "Option::is_none"`; the out-of-line `TaggedSerializer::serialize_struct` `0x471b870` gets struct name `"ScheduleCancelAction"` (`0x7d2de6`, len 0x14) and that count; if `Some`, the key `"time"` (`0x459e8c`) is written through `0x41c6110` only in struct-map mode, then the `u64` at `self+8` through `0x3d517e0`.
- **Recovered schema**: `ScheduleCancelAction { #[serde(skip_serializing_if = "Option::is_none")] time: Option<u64> }`, wire `{"type": "scheduleCancel"}` or `{"type": "scheduleCancel", "time": t}` (rmp struct-map), `["scheduleCancel"]` / `["scheduleCancel", t]` (array mode); exercised by the clean-room driver.

## Negative results (not registered)

Same driver, same build, compiled but not byte-identical:

| FDE | Size | Variant | Clean-room struct tried | Rebuilt size | Difference |
| --- | ---: | --- | --- | ---: | --- |
| `0x46d72c0` | 201 | `reassessFees` | `ReassessFeesAction {}` | 198 | epilogue: node stores the result tag separately on the Ok and Err paths, rebuild tail-merges the tag store |
| `0x46ab490` | 276 | `cDeposit2` | `{ wei: u64 }` | 304 | same epilogue difference plus register assignment |
| `0x44b4eb0`, `0x46cd3a0` | 281 | `setReferrer`, `registerReferrer` | `{ code: String }` | 292 | node spills `self` and reloads the `String` ptr/len after the key write; rebuild hoists the loads |
| `0x46cb440` | 281 | `setDisplayName` | `{ display_name: String }` | 292 | as above |
| `0x46d3830` | 281 | `createSubAccount` | `{ name: String }` | 292 | as above |
| `0x36ab7f0` | 284 | `validatorL1Stream` | `{ risk_free_rate: String }` | 292 | as above, 3 more bytes |

The field keys, call targets and control flow of these arms agree with the tried structs (observation from the node bodies), so the schemas are good leads, but the codegen difference is unexplained and no window is claimed.

## Inferences and harness notes

- Codegen-unit shape: the arm serializers live far from `0x36b1600` in node #115, so the calls are cross-CGU. In the small clean-room crate the arm structs share module `arms` with 40 stand-in `Filler*` payload structs (no schema claim) so that rustc does not merge the arms CGU with the CGU holding the `rmp::encode::str::write_str` instance; with the fillers in the `action` module instead, `write_str` was inlined for the constant key and no arm matched.

## Limitations

- One FDE registered; 85 arm serializers under `0x36b1600` remain unregistered, including the seven negatives above.
- `rebuilt.bin` holds unlinked compiler section bytes; relocation fields are masked and their destinations verified separately. No linked raw identity claimed. No captured binary was executed. No gate changes.

## Offline reproduction

Toolchain and locked crates as in `RE-005-i3912-multisig-tagged-rmp` (`rustc 1.95.0`, sv1 lockfile: `serde 1.0.217`, `rmp-serde 1.3.0`). Two builds give identical bodies and relocations. Negative controls: 170 non-relocation byte flips, 5 relocation shifts, 1 extent truncation and 2 `.rodata` literal mutations are rejected; caller literals are re-read from the node.

```bash
d=research/work-items/RE-005-i3912-tagged-arm-serializers
bash "$d/build.sh" work/i3912/arms-build
PYTHONDONTWRITEBYTECODE=1 python3 "$d/verify.py" --self-test --build-dir work/i3912/arms-build
(cd "$d" && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v tests/test_action_wire_i3912_tagged_arm_serializers_115.py
```
