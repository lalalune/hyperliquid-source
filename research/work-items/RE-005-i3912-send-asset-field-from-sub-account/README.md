# RE-005-i3912-send-asset-field-from-sub-account

Issue 3912, component action-wire, target node 115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

## Result

The fromSubAccount field helper of the sendAsset arm, at 0x471b410..0x471b48e, 126 B, matches its exact node 115
FDE extent, relocation-qualified, in an independent rustc 1.95.0 ThinLTO rebuild: 114/114 non-relocation bytes,
3 relocations. The window is newly registered. Its only direct caller is the sendAsset arm 0x46cac60, registered
by RE-005-i3912-tagged-arm-send-asset. Its .rodata relocation binds to the key fromSubAccount.

## Observations

The function is an rmp Compound SerializeStruct::serialize_field instance with its value argument promoted. It
receives the serializer and the string pointer and length as values. In map mode it writes the key
fromSubAccount (14 B) and then the string through 0x41c6110. In the rebuild its symbol is
rmp_serde::encode::Compound as SerializeStruct::serialize_field.

## Source and controls

driver.rs is identical to the RE-005-i3912-tagged-arm-send-asset driver. The helper comes from the plain String
field from_sub_account of SendAssetAction. verify.py selects the single 126 B serialize_field instance in the
rebuild. controls.py rebuilds from-sub-account-newtype, with that field as a Txt newtype. That rebuild also gives a
relocation-qualified helper (offline.log), so this control does not distinguish the two forms. It is kept as a
record, not as a negative.

## Reproduce

Use a fresh CARGO_TARGET_DIR. The build script requires exactly one rlib per dependency.

    export CARGO_TARGET_DIR=$PWD/work/i3912/target-send-asset-fields
    bash research/work-items/RE-005-i3912-send-asset-field-from-sub-account/build.sh work/i3912/send-asset-field-from-sub-account-build
    python3 -B research/work-items/RE-005-i3912-send-asset-field-from-sub-account/verify.py --generate work/i3912/send-asset-field-from-sub-account-build --self-test
    python3 -B research/work-items/RE-005-i3912-send-asset-field-from-sub-account/controls.py

offline.log holds these commands with their output.
