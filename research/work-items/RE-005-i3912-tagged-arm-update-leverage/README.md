# RE-005-i3912-tagged-arm-update-leverage

Issue 3912, component action-wire, target node 115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

## Result

The updateLeverage arm serializer at 0x3c21f80..0x3c2220e, 654 B, matches its exact node 115 FDE extent,
relocation-qualified, in an independent rustc 1.95.0 ThinLTO rebuild: 594/594 non-relocation bytes, 15
relocations. The window is newly registered. Its only direct caller is Action::serialize 0x36b1600 (call at
0x36b3585). The caller passes the variant name UpdateUserLeverage (18 B) and the tag updateLeverage (14 B). The
arm .rodata relocations bind to the keys asset, isCross and leverage.

The same build still matches the evmUserModify arm 0x46ca4a0, the evmRawTx arm 0x44b0e30, the
hip3LiquidatorTransfer arm 0x46d7bb0, the SystemUsdClassTransfer arm 0x44cccf0 and the validatorL1Status arm
0x3c21d70. All five are already registered, so only the new 654 B window is credited here.

## Observations

The arm writes a map of length 4: the type entry, key asset with the u32 at +4, key isCross with the bool at +8,
and key leverage with the u32 at +0. Both u32 values go through the rmp integer writer 0x3d517e0 and are loaded
after their key writes. The bool marker goes through Marker::to_u8 (0x3d52310) and is pushed inline. leverage
sits at +0 although it is declared last, which matches rustc placing a NonZeroU32 niche field first.

## Source and controls

driver.rs is the RE-005-i3912-tagged-arm-evm-user-modify driver with this arm added in arms:

    pub struct Leverage(pub NonZeroU32);
    pub struct AssetIdx(pub u32);
    #[serde(rename_all = "camelCase")]
    pub struct UpdateLeverageAction { pub asset: AssetIdx, pub is_cross: bool, pub leverage: Leverage }
    #[serde(rename = "updateLeverage")]
    UpdateUserLeverage(UpdateLeverageAction),

All derive Serialize. controls.py rebuilds asset-bare-u32, with asset as a plain u32. It is 643 B and not
relocation-qualified. The names Leverage and AssetIdx are stand-ins. The src/node115-alt-trading-action-serialize
crate has newtypes Asset u32 and Leverage NonZeroU32.

## Reproduce

Use a fresh CARGO_TARGET_DIR. The build script requires exactly one rlib per dependency.

    export CARGO_TARGET_DIR=$PWD/work/i3912/target-update-leverage
    bash research/work-items/RE-005-i3912-tagged-arm-update-leverage/build.sh work/i3912/tagged-arm-update-leverage-build
    python3 -B research/work-items/RE-005-i3912-tagged-arm-update-leverage/verify.py --generate work/i3912/tagged-arm-update-leverage-build --self-test
    python3 -B research/work-items/RE-005-i3912-tagged-arm-update-leverage/controls.py

offline.log holds these commands with their output.
