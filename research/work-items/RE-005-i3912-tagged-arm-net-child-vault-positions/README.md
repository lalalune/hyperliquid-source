# RE-005-i3912-tagged-arm-net-child-vault-positions

Issue 3912, component action-wire, target node 115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

## Result

The NetChildVaultPositionsAction arm serializer at 0x46d80d0..0x46d827a, 426 B, matches its exact node 115 FDE
extent, relocation-qualified, in an independent rustc 1.95.0 ThinLTO rebuild: 382/382 non-relocation bytes, 11
relocations. The window is newly registered. Its only direct caller is Action::serialize 0x36b1600 (call at
0x36b308d). The caller passes the variant name NetChildVaultPositions (22 B) and the tag
NetChildVaultPositionsAction (28 B). The arm .rodata relocations bind to the keys childVaultAddresses and assets.

The same build still matches the sendAsset arm 0x46cac60, the evmRawTx arm 0x44b0e30, the hip3LiquidatorTransfer
arm 0x46d7bb0, the SystemUsdClassTransfer arm 0x44cccf0 and the validatorL1Status arm 0x3c21d70. All five are
already registered, so only the new 426 B window is credited here.

## Observations

The arm writes a map of length 3: the type entry, then key childVaultAddresses. It passes the field at +0 to
0x416bc40, which has two callers. Then it writes key assets and passes the field at +0x18 to 0x41a3420, an rmp
serialize_newtype_struct instance called with the name UnvalidatedCollection (21 B). Neither callee matches in
this build, and neither is registered here.

## Source and controls

driver.rs is the RE-005-i3912-tagged-arm-send-asset driver with this arm added in arms:

    pub struct UnvalidatedCollection<T>(pub T);
    pub struct AssetPos { pub a: u32, pub p: u64 }
    #[serde(rename_all = "camelCase")]
    pub struct NetChildVaultPositionsAction {
        pub child_vault_addresses: Vec<H160>,
        pub assets: UnvalidatedCollection<Vec<AssetPos>>,
    }

All derive Serialize. Vec<H160> and AssetPos are stand-ins. The bytes fix only the two 24-byte field slots, the
out-of-line calls and the UnvalidatedCollection name. controls.py rebuilds assets-without-wrapper, with assets as a
plain Vec<AssetPos>. It is 414 B and not relocation-qualified.

## Reproduce

Use a fresh CARGO_TARGET_DIR. The build script requires exactly one rlib per dependency.

    export CARGO_TARGET_DIR=$PWD/work/i3912/target-net-child-vault
    bash research/work-items/RE-005-i3912-tagged-arm-net-child-vault-positions/build.sh work/i3912/tagged-arm-net-child-vault-positions-build
    python3 -B research/work-items/RE-005-i3912-tagged-arm-net-child-vault-positions/verify.py --generate work/i3912/tagged-arm-net-child-vault-positions-build --self-test
    python3 -B research/work-items/RE-005-i3912-tagged-arm-net-child-vault-positions/controls.py

offline.log holds these commands with their output.
