# RE-005-i3912-tagged-arm-sub-account-spot-transfer

Issue 3912, component action-wire, target node 115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

## Result

The subAccountSpotTransfer arm serializer at 0x46d8d10..0x46d901a, 778 B, matches its exact node 115 FDE extent,
relocation-qualified, in an independent rustc 1.95.0 ThinLTO rebuild: 702/702 non-relocation bytes, 19
relocations. The window is newly registered. Its only direct caller is Action::serialize 0x36b1600 (call at
0x36b22ac). The caller passes the variant name SubAccountSpotTransfer and the tag subAccountSpotTransfer (22 B
each). The arm .rodata relocations bind to the keys subAccountUser, isDeposit, token and amount.

The same build still matches the updateLeverage arm 0x3c21f80, the evmRawTx arm 0x44b0e30, the
hip3LiquidatorTransfer arm 0x46d7bb0, the SystemUsdClassTransfer arm 0x44cccf0 and the validatorL1Status arm
0x3c21d70. All five are already registered, so only the new 778 B window is credited here.

## Observations

The arm writes a map of length 5: the type entry, key subAccountUser with the 20 bytes at +0x30 hex-encoded
through the impl-serde GOT call, key isDeposit with the bool at +0x44, key token with the string at +0 (pointer
+8, length +0x10) and key amount with the string at +0x18 (pointer +0x20, length +0x28). Both strings are loaded
after their key writes.

## Source and controls

driver.rs is the RE-005-i3912-tagged-arm-update-leverage driver with this arm added in arms:

    pub struct TokenName(pub String);
    pub struct AmountStr(pub String);
    #[serde(rename_all = "camelCase")]
    pub struct SubAccountSpotTransferAction {
        pub sub_account_user: H160, pub is_deposit: bool, pub token: TokenName, pub amount: AmountStr,
    }

All derive Serialize. controls.py rebuilds plain-strings, with token and amount as plain String. It is 754 B
and not relocation-qualified. The names TokenName and AmountStr are stand-ins and are not in the binary.

## Reproduce

Use a fresh CARGO_TARGET_DIR. The build script requires exactly one rlib per dependency.

    export CARGO_TARGET_DIR=$PWD/work/i3912/target-spot-transfer
    bash research/work-items/RE-005-i3912-tagged-arm-sub-account-spot-transfer/build.sh work/i3912/tagged-arm-sub-account-spot-transfer-build
    python3 -B research/work-items/RE-005-i3912-tagged-arm-sub-account-spot-transfer/verify.py --generate work/i3912/tagged-arm-sub-account-spot-transfer-build --self-test
    python3 -B research/work-items/RE-005-i3912-tagged-arm-sub-account-spot-transfer/controls.py

offline.log holds these commands with their output.
