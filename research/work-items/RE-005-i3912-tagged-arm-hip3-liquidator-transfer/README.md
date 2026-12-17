# RE-005-i3912-tagged-arm-hip3-liquidator-transfer

Issue 3912, component action-wire, target node 115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

## Result

The hip3LiquidatorTransfer arm serializer at 0x46d7bb0..0x46d7dff, 591 B, matches its exact node 115 FDE extent,
relocation-qualified, in an independent rustc 1.95.0 ThinLTO rebuild: 531/531 non-relocation bytes, 15
relocations. The window is newly registered. Its only direct caller is Action::serialize 0x36b1600 (call at
0x36b2405). The caller passes the variant name Hip3LiquidatorTransfer and the tag hip3LiquidatorTransfer (22 B
each). The arm .rodata relocations bind to the keys dex, ntl and isDeposit.

The same build still matches the SystemUsdClassTransfer arm 0x44cccf0, the validatorL1Status arm 0x3c21d70 and
the Order arm 0x36adf90. All three are already registered, so only the new 591 B window is credited here.

## Observations

The arm writes a map of length 4: the type entry, key dex with a string (pointer at +8, length at +0x10), key ntl
with a u64 at +0x18 written by 0x3d517e0, and key isDeposit with the bool at +0x20. The dex pointer and length and
the ntl value are loaded after their key writes. The bool is loaded before its key write. The bool marker is
pushed onto the output Vec inline, as in the SystemUsdClassTransfer arm.

## Source and controls

driver.rs is the RE-005-i3912-tagged-arm-usd-class-transfer driver with this arm added:

    pub struct Dex(pub String);                        // derive(Serialize)
    #[serde(rename_all = "camelCase")]
    pub struct Hip3LiquidatorTransferAction { pub dex: Dex, pub ntl: Ntl, pub is_deposit: bool }
    Hip3LiquidatorTransfer(Hip3LiquidatorTransferAction),

controls.py rebuilds dex-plain-string, with dex as a plain String. It is 601 B and not relocation-qualified. The
bytes show that dex goes through a newtype, as ntl does. The names Dex and Ntl are stand-ins and are not in the
binary.

## Reproduce

Use a fresh CARGO_TARGET_DIR. The build script requires exactly one rlib per dependency.

    export CARGO_TARGET_DIR=$PWD/work/i3912/target-hip3
    bash research/work-items/RE-005-i3912-tagged-arm-hip3-liquidator-transfer/build.sh work/i3912/tagged-arm-hip3-liquidator-transfer-build
    python3 -B research/work-items/RE-005-i3912-tagged-arm-hip3-liquidator-transfer/verify.py --generate work/i3912/tagged-arm-hip3-liquidator-transfer-build --self-test
    python3 -B research/work-items/RE-005-i3912-tagged-arm-hip3-liquidator-transfer/controls.py

offline.log holds these commands with their output.
