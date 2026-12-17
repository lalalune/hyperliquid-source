# RE-005-i3912-tagged-arm-send-asset

Issue 3912, component action-wire, target node 115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

## Result

The sendAsset arm serializer at 0x46cac60..0x46caee7, 647 B, matches its exact node 115 FDE extent,
relocation-qualified, in an independent rustc 1.95.0 ThinLTO rebuild: 563/563 non-relocation bytes, 21
relocations. The window is newly registered. Its only direct caller is Action::serialize 0x36b1600 (call at
0x36b24eb). The caller passes the variant name AgentSendAsset (14 B) and the tag sendAsset (9 B). The arm .rodata relocations bind to the keys destination, sourceDex, destinationDex, token and amount.

The same build still matches the subAccountSpotTransfer arm 0x46d8d10, the evmRawTx arm 0x44b0e30, the
hip3LiquidatorTransfer arm 0x46d7bb0, the SystemUsdClassTransfer arm 0x44cccf0 and the validatorL1Status arm
0x3c21d70. All five are already registered, so only the new 647 B window is credited here.

## Observations

The arm writes a map of length 8: the type entry, then five strings inline: destination at +0, sourceDex at
+0x18, destinationDex at +0x30, token at +0x48 and amount at +0x60. Each string pointer and length is loaded after
its key write. The last two entries go through out-of-line rmp Compound::serialize_field instances with this arm
as their only caller. 0x471b410 writes key fromSubAccount and gets the string pointer and length at +0x80 and
+0x88 as values. 0x471b370 writes key nonce and gets the u64 at +0x90 as a value. These two helpers also match in
this build. RE-005-i3912-send-asset-field-from-sub-account and RE-005-i3912-send-asset-field-nonce register them.

## Source and controls

driver.rs is the RE-005-i3912-tagged-arm-sub-account-spot-transfer driver with this arm added in arms:

    pub struct Txt(pub String);
    #[serde(rename_all = "camelCase")]
    pub struct SendAssetAction {
        pub destination: Txt, pub source_dex: Txt, pub destination_dex: Txt, pub token: Txt, pub amount: Txt,
        pub from_sub_account: String,
        pub nonce: u64,
    }

Both derive Serialize. The last two fields are a plain String and u64 here. With either of them as a newtype
instead, the arm and both field helpers rebuild to the same bytes (offline.log of
RE-005-i3912-send-asset-field-from-sub-account and RE-005-i3912-send-asset-field-nonce), so the bytes do not
say which form the original used for those two fields. controls.py rebuilds plain-strings, with the five
leading strings as plain String. It is 662 B and not relocation-qualified. The name Txt is a stand-in.

## Reproduce

Use a fresh CARGO_TARGET_DIR. The build script requires exactly one rlib per dependency.

    export CARGO_TARGET_DIR=$PWD/work/i3912/target-send-asset
    bash research/work-items/RE-005-i3912-tagged-arm-send-asset/build.sh work/i3912/tagged-arm-send-asset-build
    python3 -B research/work-items/RE-005-i3912-tagged-arm-send-asset/verify.py --generate work/i3912/tagged-arm-send-asset-build --self-test
    python3 -B research/work-items/RE-005-i3912-tagged-arm-send-asset/controls.py

offline.log holds these commands with their output.
