# RE-008 / #3912: which module and codegen-unit split gives the order-id, SetGlobal, validator-set and MultiSigPayload readers?

- Component ID: `action-wire` (`ModifyWire`: `orderbook`, as its registered copies)
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Claim status: observation (bodies, frames, referents); inference (Rust names and module placement)
- Scope: fifteen `serde` content readers, one missing-field reader and three drops. Callees are compared but not claimed. No progress gate is requested.

## Result

Nineteen functions, 61,809 bytes, equal outside their ELF relocation fields; 57,246 bytes are raw-equal. They have thirteen distinct bodies.

| Addresses (VA, whole FDE) | Size | Reader | Error type | Build |
| --- | ---: | --- | --- | --- |
| `0x2033b60` | 3,744 | `ModifyAction` | serde_json | wires, 3 units |
| `0x20dd8c0` | 2,822 | `ModifyWire` | serde_json | wires, 3 units |
| `0x269f3b0` | 522 | `OidOrCloid` | serde_json | wires, 3 units |
| `0x2076110` | 6,293 | `SetGlobalAction` | rmp_serde | actions, 8 units |
| `0x2095900` | 6,409 | `SetGlobalAction` | serde_json | actions, 8 units |
| `0x3a30950`, `0x56cfd70` | 6,412 | `SetGlobalAction` | rmp_serde | actions, 16 units |
| `0x201d130`, `0x3a95460`, `0x56e71a0` | 4,650 | `SignValidatorSetUpdateAction` | rmp_serde | actions, 8 units |
| `0x210afd0`, `0x39c88e0`, `0x56c4d20` | 2,721 | `VoteEthFinalizedValidatorSetUpdateAction` | rmp_serde | actions, 8 units |
| `0x51d4100` | 661 | `BTreeMap<ValidatorProfile, SetValZST>::insert` | none | actions, 8 units |
| `0x20bc850` | 5,260 | `MultiSigPayload` | rmp_serde | multi, 4 units |
| `0x4d3f8c0` | 113 | `Box<Action>` from a missing field | rmp_serde | actions, 8 units |
| `0x23108c0` | 790 | drop of `OutcomeDeployOperation` | none | actions, 8 units |
| `0x3b627f0`, `0x3b62920` | 129 | drop of `LiquidateRequest` or of `LiquidateAction` (same body) | none | actions, 8 units |

Callers (direct `call`): `0x2033b60` from `0x2b817d0`, `0x2bd34f0`; `0x20dd8c0` from `0x21e8a30`; `0x269f3b0` twice each from
`0x2033b60` and `0x20dd8c0`; `0x2076110`, `0x201d130` and `0x210afd0` each from `0x2b84370`, `0x2bd6140`, `0x2bd8480`;
`0x3a30950` from `0x36b6980`, `0x36baef0`, `0x36bd1f0`; `0x56cfd70` from `0x4d3f940`, `0x4d8bd80`, `0x4e11020`; `0x51d4100` from `0x5694860`;
`0x2095900` from `0x2b817d0` and `0x2bd34f0`; `0x20bc850` twice from `0x207bec0`; `0x4d3f8c0` from `0x5707dd0`.

## What the source has to say

Two existing first-party models are patched; the shared sources are not edited.

- `SetGlobalAction`: `external_perp_pxs`, `usdt_usdc_px` and `native_px` have `#[serde(default)]`. The target accepts a one-element
  sequence. `external_perp_pxs` is the `UnvalidatedMap` newtype and `pxs` the `UnvalidatedVec` newtype. With the plain collection for `pxs`
  the MessagePack readers still match, the JSON reader does not (7,020 bytes).
- `validator_set` is `Unvalidated<BridgeValidatorSet>` in both validator-set actions.
- `OidOrCloid` is defined in the module of the payloads (`wires.patch`). Its JSON reader ends in the cold `Error::custom`, and is inlined into the
  two readers only when it shares their codegen unit. This placement is an inference from inlining, not a recovered path.
- `MultiSigPayload.multi_sig_user` is `Unvalidated<Address>`: `0x20bc850` reads it through `0x2125310` and `outer_signer`, a plain `Address`, through `0x211f110`.
- `0x20bc850` also needs a second user of `Action`'s missing-field reader (`0x2bd60c0`, called from `0x18edd30` and from here). `multi.rs` is the
  RE-010 harness program plus readers of a six-field `DelayedAction` stand-in. Without that user the missing-field reader is inlined and the payload
  reader has 4,601 bytes. The stand-in's field types are a build device, not a claim.
- Codegen-unit counts are fitted (1-6, 8 and 16 were tried on the actions model, 3-6 on multi; 1-6, 8, 16, 32 and 64 on wires). They stand in for the node's own
  partition: `0x2076110` calls `VecDeque::drop` as a function that may unwind, `0x3a30950` does not.

## Reproduce

From the repository root, rustc and cargo 1.95.0, offline, no target code executed:

```
bash research/work-items/RE-008-i3912-oid-global-set-readers/build.sh work/oid-global-1   # four builds, about six minutes
python3 -B research/work-items/RE-008-i3912-oid-global-set-readers/check.py --build work/oid-global-1
python3 -B research/work-items/RE-008-i3912-oid-global-set-readers/check.py
```

Two fresh builds in different directories gave the same `census.json` and `bodies.bin`. `offline.log` is the output of the last command.

## Checks

- Positive: whole FDE, CIE, CFI and LSDA equality; every relocated field resolved (functions start at an FDE, constants and
  jump-table arms equal the target's, relocated data points at relocated data).
- Corruption: one changed fixed byte per body and one changed LSDA byte are rejected.
- Negative: the unpatched actions model at five units gives 7,098 bytes for `SetGlobalAction`, 4,383 for `SignValidatorSetUpdateAction` and
  2,371 for `VoteEthFinalizedValidatorSetUpdateAction`; only `0x51d4100` (and `0x269f3b0`) match without the patch.
  The two `SetGlobalAction` bodies differ, so neither build serves both.

## Gaps

- Callees that the build also defines are compared; those that differ are printed by `check.py`: the `Signature` reader (4,276 bytes, built 3,983),
  the price-pair and map readers under `SetGlobalAction` (666 and 366, built 271 and 318), two `Error::custom`/field visitors of the wires build, and
  `VecDeque::drop` at `0x24fa670` (same size, two fixed bytes). These are not claimed here.
- Vtable and `Location` referents are checked only to be relocated data, not compared field by field.
- `SetGlobalAction` from JSON at `0x3a651e0` (6,515 bytes): the 16-unit build equals it outside relocations, but another lane had claimed the
  address, so it is not registered here.
- `MultiSigPayload` from JSON at `0x20f00b0` (4,570 bytes): the multi build has the same length and the same blocks. One cleanup block (drop of the
  unboxed `Action` after a failed allocation) stands one place earlier, which leaves 70 fixed bytes different. Not claimed.
- The symbol of `0x20bc850` is a legacy one without its visitor type. The visitor is identified by the callees (the `MultiSigPayload` field
  visitor `0x2d12680`) and by the strings `struct MultiSigPayload with 3 elements` and `multiSigUser`.
- `0x2c97a00` (drop of `Action`, 4,192 bytes) is built with 4,937 bytes, so the enum's drop is not settled.
