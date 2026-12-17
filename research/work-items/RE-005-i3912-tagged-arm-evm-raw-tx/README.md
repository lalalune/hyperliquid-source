# RE-005-i3912-tagged-arm-evm-raw-tx

Issue 3912, component action-wire, target node 115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

## Result

The evmRawTx arm serializer at 0x44b0e30..0x44b0f84, 340 B, matches its exact node 115 FDE extent,
relocation-qualified, in an independent rustc 1.95.0 ThinLTO rebuild: 308/308 non-relocation bytes, 8
relocations. The window is newly registered. Its only direct caller is Action::serialize 0x36b1600 (call at
0x36b3259). The caller passes the variant name EvmRawTx and the tag evmRawTx (8 B each). The arm .rodata
relocations bind to the key data. The name Unvalidated (11 B) is also passed to the callee.

The same build still matches the hip3LiquidatorTransfer arm 0x46d7bb0, the SystemUsdClassTransfer arm 0x44cccf0
and the validatorL1Status arm 0x3c21d70. All three are already registered, so only the new 340 B window is
credited here.

## Observations

The arm writes a map of length 2: the type entry and key data. It then passes the payload pointer (the field at
+0) to 0x41a0cb0, an rmp serialize_newtype_struct instance called with the name Unvalidated. 0x41a0cb0 has no
other caller. It is not reproduced or registered here.

## Source and controls

driver.rs is the RE-005-i3912-tagged-arm-hip3-liquidator-transfer driver with this arm added in arms:

    pub struct Unvalidated<T>(pub T);
    pub struct EvmRawTxAction { pub data: Unvalidated<Vec<u8>> }

Both derive Serialize. Vec<u8> is a stand-in payload. The bytes show only that a newtype struct named
Unvalidated wraps the field and is serialized out of line. They say nothing about the payload type. The
src/node115-alt-trading-action-serialize crate also uses an Unvalidated newtype.

controls.py rebuilds no-unvalidated-wrapper, with data as a plain Vec<u8>. It is 324 B and not
relocation-qualified.

## Reproduce

Use a fresh CARGO_TARGET_DIR. The build script requires exactly one rlib per dependency.

    export CARGO_TARGET_DIR=$PWD/work/i3912/target-evm-raw-tx
    bash research/work-items/RE-005-i3912-tagged-arm-evm-raw-tx/build.sh work/i3912/tagged-arm-evm-raw-tx-build
    python3 -B research/work-items/RE-005-i3912-tagged-arm-evm-raw-tx/verify.py --generate work/i3912/tagged-arm-evm-raw-tx-build --self-test
    python3 -B research/work-items/RE-005-i3912-tagged-arm-evm-raw-tx/controls.py

offline.log holds these commands with their output.
