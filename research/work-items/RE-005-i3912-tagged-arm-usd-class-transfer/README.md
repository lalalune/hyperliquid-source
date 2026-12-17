# RE-005-i3912-tagged-arm-usd-class-transfer

Issue 3912, component action-wire, target node 115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

## Result

The SystemUsdClassTransferAction arm serializer at 0x44cccf0..0x44cceff, 527 B, matches its exact node 115 FDE
extent, relocation-qualified, in an independent rustc 1.95.0 ThinLTO rebuild: 479/479 non-relocation bytes, 12
relocations. The window is newly registered. Its only direct caller is Action::serialize 0x36b1600 (call at
0x36b3751). The caller passes the variant name SystemUsdClassTransfer (22 B) and the tag
SystemUsdClassTransferAction (28 B). The arm .rodata relocations bind to the keys ntl and toPerp.

The same build still matches the validatorL1Status arm 0x3c21d70, the bridge-deposit struct 0x46ccda0 and the
Order arm 0x36adf90. All three are already registered, so only the new 527 B window is credited here.

## Observations

The arm writes a map of length 3: the type entry, key ntl with a u64 written by the rmp integer writer 0x3d517e0,
and key toPerp with a bool. The bool marker comes from rmp Marker::to_u8 (0x3d52310) and is pushed onto the
output Vec inline, with the grow path through 0x43bd550 and 0x43bd910.

## Source and controls

driver.rs is the RE-005-i3912-tagged-arm-l1status driver, including its reserve device, with this arm added:

    pub struct Ntl(pub u64);                           // derive(Serialize)
    #[serde(rename_all = "camelCase")]
    pub struct SystemUsdClassTransferAction { pub ntl: Ntl, pub to_perp: bool }
    #[serde(rename = "SystemUsdClassTransferAction")]
    SystemUsdClassTransfer(SystemUsdClassTransferAction),

controls.py rebuilds ntl-bare-u64, with ntl as a plain u64. It is 530 B and not relocation-qualified. The bytes
show that ntl goes through a u64 newtype, as with the fee in RE-005-i3912-tagged-arm-builder and usd in
RE-005-i3912-bridge-deposit-struct. The name Ntl is a stand-in and is not in the binary.

## Reproduce

Use a fresh CARGO_TARGET_DIR. The build script requires exactly one rlib per dependency.

    export CARGO_TARGET_DIR=$PWD/work/i3912/target-usd-class
    bash research/work-items/RE-005-i3912-tagged-arm-usd-class-transfer/build.sh work/i3912/arms-usd-class-transfer-build
    python3 -B research/work-items/RE-005-i3912-tagged-arm-usd-class-transfer/verify.py --generate work/i3912/arms-usd-class-transfer-build --self-test
    python3 -B research/work-items/RE-005-i3912-tagged-arm-usd-class-transfer/controls.py

offline.log holds these commands with their output.
