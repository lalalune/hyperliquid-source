# RE-005-i3912-send-asset-field-nonce

Issue 3912, component action-wire, target node 115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

## Result

The nonce field helper of the sendAsset arm, at 0x471b370..0x471b401, 145 B, matches its exact node 115
FDE extent, relocation-qualified, in an independent rustc 1.95.0 ThinLTO rebuild: 133/133 non-relocation bytes,
3 relocations. The window is newly registered. Its only direct caller is the sendAsset arm 0x46cac60, registered
by RE-005-i3912-tagged-arm-send-asset. Its .rodata relocation binds to the key nonce.

## Observations

The function is an rmp Compound SerializeStruct::serialize_field instance with its value argument promoted. It
receives the serializer and the u64 as values. In map mode it writes the key nonce (5 B) and then the u64
through the rmp integer writer 0x3d517e0. In the rebuild its symbol is
rmp_serde::encode::Compound as SerializeStruct::serialize_field.

## Source and controls

driver.rs is identical to the RE-005-i3912-tagged-arm-send-asset driver. The helper comes from the plain u64
field nonce of SendAssetAction. verify.py selects the single 145 B serialize_field instance in the
rebuild. controls.py rebuilds nonce-newtype, with that field as the Ntl u64 newtype. That rebuild also gives a
relocation-qualified helper (offline.log), so this control does not distinguish the two forms. It is kept as a
record, not as a negative.

## Reproduce

Use a fresh CARGO_TARGET_DIR. The build script requires exactly one rlib per dependency.

    export CARGO_TARGET_DIR=$PWD/work/i3912/target-send-asset-fields
    bash research/work-items/RE-005-i3912-send-asset-field-nonce/build.sh work/i3912/send-asset-field-nonce-build
    python3 -B research/work-items/RE-005-i3912-send-asset-field-nonce/verify.py --generate work/i3912/send-asset-field-nonce-build --self-test
    python3 -B research/work-items/RE-005-i3912-send-asset-field-nonce/controls.py

offline.log holds these commands with their output.
