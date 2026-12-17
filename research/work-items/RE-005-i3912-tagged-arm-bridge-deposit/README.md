# RE-005 / #3912 · Node #115 `action-wire` tagged `Action` arm serializers, batch 6: L1ValidatorVoteBridgeDeposit and the eth-id struct

- **Target binary**: Linux x86-64 `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- **Component**: `action-wire` (`l1/action/*`, GitHub issue `#3912`), approach B (denominator growth).
- **Question**: Can the `l1ValidatorVoteBridgeDeposit` arm (`0x421cde0`) and the nested serializers it reaches (`0x46ccda0` bridge-deposit struct, `0x44d3300` eth-id struct), none of them in `research/byte-windows.json`, be reproduced?

## Matched (newly registered)

| FDE VA range (end excl.) | Size | Raw equal | Equal outside relocs | Relocs | Role |
| --- | ---: | ---: | ---: | ---: | --- |
| `0x44d3300..0x44d3575` | 629 | 534/629 | 533/533 | 24 | eth-id struct `Serialize::serialize::<&mut rmp_serde::Serializer<..>>` (5 fields, inline unit-enum jump table), no LSDA |
| `0x421cde0..0x421cf24` | 324 | 297/324 | 296/296 | 7 | `l1ValidatorVoteBridgeDeposit` payload `Serialize::serialize::<TaggedSerializer<..rmp..>>`, no LSDA |

Both extents were checked against the registry before registration (no overlap). 953 B newly registered.

- **Eth-id struct (observation)**: map/array length 5; keys `"b"`, `"t"`, `"e"`, `"i"`, `"h"`; `b`/`t`/`i` are `u64` at `+0`/`+8`/`+0x10` written by `0x3d517e0`; `e` is a byte at `+0x38` dispatched through the `.rodata` jump table `0x7cfbc0` to unit-variant names; `h` at `+0x18` goes to `0x41fa130` (already registered as `primitive_types::H256` serialize). Decoded table (`verify.py`, `binding_kind: jump_table`): 0 `Deposit`, 1 `InvalidatedWithdrawal`, 2 `RequestedWithdrawal`, 3 `FinalizedWithdrawal`, 4 `FinalizedValidatorSetUpdate`, 5 `RequestedValidatorSetUpdateEvent` (32 bytes written). Four direct callers: `0x41ac06c`, `0x41d2624`, `0x46cca3b` (in the `VoteEthDepositAction` arm `0x46cc8b0`), `0x46cced9` (in `0x46ccda0`).
- **Arm (observation)**: sole direct call at `0x36b1771` in `Action::serialize` (`0x36b1600`); caller literals `"Action"`, `"L1ValidatorVoteBridgeDeposit"`, `"type"`, `"l1ValidatorVoteBridgeDeposit"` (len 28). The body writes length 2, the tag, the variant name, key `"action"` (`0x7c8794`) in map mode, then calls `0x46ccda0` with the payload pointer.
- **Recovered schema (inference, exercised by the driver)**: `{"type": "l1ValidatorVoteBridgeDeposit", "action": {"user": H160, "usd": u64, "ethId": {"b": u64, "t": u64, "e": <kind>, "i": u64, "h": H256}}}`. The node `VoteEthDepositAction` arm (`0x46cc8b0`) serializes the same three keys and calls `0x44d3300`, so the driver reuses one bridge-deposit struct for both. Field meanings (`b` block?, `t`, `i` log index?) are not established. Struct, enum and field-type names other than the serialized strings are driver stand-ins.

## Harness findings (observation from controlled rebuilds)

- **Codegen-unit merging.** rustc merges codegen units whose size estimate is below its non-incremental minimum. With the small stand-in modules, adding any module moved `rmp::encode::str::write_str` into the `Action` unit, where Order (`0x36adf90`) and ValidatorL1Stream (`0x36ab7f0`) then inlined it and stopped matching (batch 5 `README`). Each stand-in module (`lens`, `bridge`, `arms`, `action`) now carries one large straight-line `pad_*` function (no wire role), so it stays its own unit, as the node's much larger modules do. With that, this driver re-matches all five earlier #3912 functions listed in `CROSS_CHECK` (ScheduleCancel, Order, ValidatorL1Stream, AgentSetAbstraction, the abstraction enum).
- **Out-of-line eth-id.** `0x44d3300` matched only after a second caller outside the `bridge` unit (`lens::encode_eth_id`). With one caller, rustc kept `Compound::serialize_field::<EthId>` out of line and inlined the struct into it.
- **Negative, still open (`offline.log`).** The bridge-deposit struct `0x46ccda0` (405 B) rebuilds at 412 B and the `VoteEthDepositAction` arm `0x46cc8b0` (517 B) at 520 B. The rebuild loads `usd` (`[self]`) before writing the `"usd"` key, after the `impl_serde::to_hex_raw` GOT call for `user`. The node loads it after the key write, at the `write_uint` call. This is the same load-placement difference as the String arms in batch 5. Here the node's `self` pointer has escaped (`self+0x48` is passed to `to_hex_raw`) before that point. That is consistent with the node compiler being unable to prove the key write leaves `self` intact. Not resolved.

## Limitations

- Two FDEs registered (953 B). `rebuilt.bin` holds unlinked compiler section bytes. Relocation fields are masked and their destinations verified separately: 18 direct calls to FDE starts, 12 `.rodata` literals, and 1 jump table whose 6 entries are decoded to their literals. No linked raw identity is claimed. No captured binary was executed. No gate changes.

## Offline reproduction

Toolchain and locked crates as in `RE-005-i3912-tagged-arm-l1stream` (`rustc 1.95.0`, sv1 lockfile, `-Copt-level=3`, ThinLTO). The two builds give identical bodies and relocations. Negative controls rejected: 829 non-relocation byte flips, 31 relocation shifts, 2 extent truncations, 12 `.rodata` literal mutations and 1 swapped jump-table order. Use a fresh `CARGO_TARGET_DIR`; the script requires exactly one rlib per dependency.

```bash
d=research/work-items/RE-005-i3912-tagged-arm-bridge-deposit
bash "$d/build.sh" work/i3912/arms-bridge-deposit-build
PYTHONDONTWRITEBYTECODE=1 python3 "$d/verify.py" --self-test --build-dir work/i3912/arms-bridge-deposit-build
(cd "$d" && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v tests/test_action_wire_i3912_tagged_arm_bridge_deposit_115.py
```
