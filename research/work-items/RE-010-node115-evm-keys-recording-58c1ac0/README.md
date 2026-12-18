# RE-010: recording copy of the SendToEvmWithData key selector at 0x58c1ac0

- Component: `action-dispatch`. Issue: #3924.
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
- Claim status: the compiled function equals the node function in all 414 bytes outside relocation fields. Static only.

## Observations

- `0x58c1ac0..0x58c1c76` is a complete 438-byte FDE. It is called from arm 75 of the recording key selector router
  `0x4e0fd10` (call at `0x4e0fd9f`) and from the recording dispatch wrapper `0x553b0d0` (call at `0x553b655`).
- The central copy `0x23992e0` is matched by [RE-010-node115-dispatch-low-evm-keys](../RE-010-node115-dispatch-low-evm-keys/README.md).
  The timed copy `0x58c1900` is registered as its exact copy. Outside relocation fields this copy differs from both of them
  in two displacements only: the disabled flag at context `+0x4e1c` instead of `+0x42ac` (body offset 40) and the DEX table at
  `+0x1330` instead of `+0x7c0` (body offset 189). Both differ by 0xb70, the field shift of the recording exchange layout
  noted in [RE-010-node115-timed-recording-wrappers-wave2](../RE-010-node115-timed-recording-wrappers-wave2/README.md).

## Method

[main.rs](main.rs) is the central packet's source with those two offsets changed and nothing else. The verifier reuses the
central packet's field bindings, field validation and comparison: six signed four-byte fields (one PLT32 call to the BTreeSet
collector and five GOTPCREL loads), each checked against the node's GOT slot, the linked callee and a second node call site.
It also checks the router's jump table entry 75, the wrapper call and that the only non-field differences from the central and
timed node copies are the two layout displacements.

## Result

| | `ytes |
| --- | ---: |
| Function | 438 |
| Equal outside relocation fields | 414 / 414 |
| Raw equal | 419 / 438 |

Two fresh offline builds agree. The 14 controls redirect each call field on both sides (12) and put back each central
offset (2); all are rejected. Commands and output: [offline.log](offline.log).

## Limits

- The rest of the context layout is padding. Only the offsets the function reads (`+0x90`, `+0x1330`, `+0x4e1c`) are tested.
- Callees are compared through their bindings, not rebuilt here.

## Reproduce

```sh
python3 research/work-items/RE-010-node115-evm-keys-recording-58c1ac0/verify.py            # replay the stored records
python3 research/work-items/RE-010-node115-evm-keys-recording-58c1ac0/verify.py --rebuild  # two offline builds, rustc 1.95.0
python3 -m unittest tests.test_evm_keys_recording_58c1ac0_115
```
