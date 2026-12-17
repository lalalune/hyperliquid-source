# RE-005-i3912-tagged-arm-evm-user-modify

Issue 3912, component action-wire, target node 115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

## Result

The evmUserModify arm serializer at 0x46ca4a0..0x46ca716, 630 B, matches its exact node 115 FDE extent,
relocation-qualified, in an independent rustc 1.95.0 ThinLTO rebuild: 586/586 non-relocation bytes, 11
relocations. The window is newly registered. Its only direct caller is Action::serialize 0x36b1600 (call at
0x36b2f34). The caller passes the variant name EvmUserModify and the tag evmUserModify (13 B each). The arm
.rodata relocation binds to the key usingBigBlocks.

The same build still matches the vaultTransfer arm 0x44c3970, the evmRawTx arm 0x44b0e30, the
hip3LiquidatorTransfer arm 0x46d7bb0, the SystemUsdClassTransfer arm 0x44cccf0 and the validatorL1Status arm
0x3c21d70. All five are already registered, so only the new 630 B window is credited here.

## Observations

The arm writes a map of length 2: the type entry and key usingBigBlocks. The value is one byte at +0. If it is 2
(None), nil 0xc0 is pushed onto the output Vec. Otherwise the marker 0xc2 | value (false or true) goes
through rmp Marker::to_u8 (0x3d52310) and is pushed. Both pushes grow through 0x43bd550 and 0x43bd910. None is written, not
skipped.

## Source and controls

driver.rs is the RE-005-i3912-tagged-arm-vault-transfer driver with this arm added in arms:

    #[serde(rename_all = "camelCase")]
    pub struct EvmUserModifyAction { pub using_big_blocks: Option<bool> }

It derives Serialize. controls.py rebuilds skip-if-none, with skip_serializing_if = "Option::is_none" on the
field. It is 356 B and not relocation-qualified.

## Reproduce

Use a fresh CARGO_TARGET_DIR. The build script requires exactly one rlib per dependency.

    export CARGO_TARGET_DIR=$PWD/work/i3912/target-evm-user-modify
    bash research/work-items/RE-005-i3912-tagged-arm-evm-user-modify/build.sh work/i3912/tagged-arm-evm-user-modify-build
    python3 -B research/work-items/RE-005-i3912-tagged-arm-evm-user-modify/verify.py --generate work/i3912/tagged-arm-evm-user-modify-build --self-test
    python3 -B research/work-items/RE-005-i3912-tagged-arm-evm-user-modify/controls.py

offline.log holds these commands with their output.
