# RE-001 · #3912: derived Clone of SendToEvmWithDataAction

Issue #3912, component `action-wire`. Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static analysis only; the node binary was not run.

## Result

The probe in `probe/` (rustc 1.95.0, ThinLTO, jemalloc, overflow checks, as in
[RE-001-i3912-outcome-deploy-clone](../RE-001-i3912-outcome-deploy-clone/README.md)) compiles
`<SendToEvmWithDataAction as Clone>::clone` to a 736 B function. It matches all four #115 copies of shape c670e15301:
668 of 668 bytes outside relocation fields are equal at 0x3d38d50, 0x5240710, 0x567a040 and 0x5b6dfb0 (2,944 B, 4 newly
registered windows). Relocation fields (17 per body: allocator, memcpy and capacity-overflow calls through the GOT, the
unwind resume call) are compared by `harness.byte_progress`, not filled from the target. `offline.log` holds the commands
and their output.

## How the type was identified

Observed in 0x3d38d50: four `String` clones with exact capacity at 0x0, 0x18, 0x30 and 0x48; a call through the first
word at 0x60 with the words at 0x78, 0x68 and 0x70 as arguments, which is `bytes::Bytes::clone` (vtable, ptr, len, data);
32 bytes copied as two vectors at 0x80; then a u64 at 0xa0, a u64 at 0xa8, a u32 at 0xb0 and bytes at 0xb4 and 0xb5. Size
184 B. The clone reads the fields in the declaration order of `SendToEvmWithDataAction` in
`src/node115-alt-trading-action-deserialize/src/payloads.rs` (chain id, chain, token, amount, source dex, recipient,
address encoding, destination chain id, gas limit, data, nonce). The callers 0x3d17fc0 and 0x5b3ea20 also call clones of
other `Action` payloads that are registered (for example 0x3d1ece0 CValidatorAction, 0x3d2ad10 ValidatorL1VoteAction).

Inference: the probe gives the one-byte enums and the 32-byte id stand-in types (`Chain`, `AddressEncoding`,
`U256([u64; 4])`). A clone of a `Copy` field compiles to the same move for any such type, so their variant lists are not
evidence. The earlier traits packet ([RE-010-i3912-action-traits-clone-debug](../RE-010-i3912-action-traits-clone-debug/README.md))
stands in a `Vec<u8>` for `EvmBytes`, so its clone of this type cannot give this body; `bytes::Bytes` 1.11.1 does.

## Replay

```sh
python3 research/work-items/RE-001-i3912-evm-data-clone/check.py --out <new directory>
python3 tools/run_tests.py --only tests/test_i3912_evm_data_clone.py
```
