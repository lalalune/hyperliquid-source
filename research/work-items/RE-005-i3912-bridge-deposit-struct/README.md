# RE-005-i3912-bridge-deposit-struct

Issue 3912, component action-wire, target node 115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

## Result

The bridge-deposit struct serializer at 0x46ccda0..0x46ccf35, 405 B, matches its exact node 115 FDE extent,
relocation-qualified, in an independent rustc 1.95.0 ThinLTO rebuild: 357/357 non-relocation bytes, 12
relocations. The window is newly registered. Its only direct caller is the matched L1ValidatorVoteBridgeDeposit
arm 0x421cde0 (call at 0x421cea1). Its .rodata relocations bind to the keys user, usd and ethId.

RE-005-i3912-tagged-arm-bridge-deposit recorded this function as an open negative at 412 B. The same build also
matches the arm 0x421cde0, the VoteEthDepositAction arm 0x46cc8b0 and the eth-id struct 0x44d3300. All three are
already registered, so only the new 405 B window is credited here.

## Change from the bridge-deposit driver

driver.rs is the RE-005-i3912-tagged-arm-bridge-deposit driver with one change. The usd field is a u64 newtype:

    pub struct BridgeDeposit { pub user: H160, pub usd: Units, pub eth_id: EthId }
    pub struct Units(pub u64);

Both derive Serialize. With a bare u64 the rebuild loads usd before the usd key write. With the newtype it loads
usd at the write_uint call, as node 115 does. The same change matched the Order builder fee in
RE-005-i3912-tagged-arm-builder. The name Units is taken from the alt crate newtypes and is not in the binary.

BridgeDeposit::serialize has two instances in the rebuild: one for TaggedSerializer, used by the VoteEthDeposit
arm, and one for the plain rmp serializer. verify.py takes the shorter one, because the tagged instance also writes
the type entry.

## Control

controls.py rebuilds usd-bare-u64, the bare-u64 field. It is 412 B and not relocation-qualified.

## Reproduce

Use a fresh CARGO_TARGET_DIR. The build script requires exactly one rlib per dependency.

    export CARGO_TARGET_DIR=$PWD/work/i3912/target-bridge-struct
    bash research/work-items/RE-005-i3912-bridge-deposit-struct/build.sh work/i3912/bridge-deposit-struct-build
    python3 -B research/work-items/RE-005-i3912-bridge-deposit-struct/verify.py --generate work/i3912/bridge-deposit-struct-build --self-test
    python3 -B research/work-items/RE-005-i3912-bridge-deposit-struct/controls.py

offline.log holds these commands with their output.
