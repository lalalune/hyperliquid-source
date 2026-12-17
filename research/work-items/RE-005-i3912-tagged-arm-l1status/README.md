# RE-005-i3912-tagged-arm-l1status

Issue 3912, component action-wire, target node 115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

## Result

The validatorL1Status arm serializer at 0x3c21d70..0x3c21f77, 519 B, matches its exact node 115 FDE extent,
relocation-qualified, in an independent rustc 1.95.0 ThinLTO rebuild: 479/479 non-relocation bytes, 10
relocations. The window is newly registered. Its only direct caller is Action::serialize 0x36b1600 (call at
0x36b37c4, caller literals ValidatorL1Status and validatorL1Status). Its .rodata relocation binds to the key v.

The same build still matches the bridge-deposit struct 0x46ccda0, the L1ValidatorVoteBridgeDeposit arm 0x421cde0
and the Order arm 0x36adf90. All three are already registered, so only the new 519 B window is credited here.

## Observations

The arm writes a map of length 2: the type entry and key v. If the Option tag byte is 1, the 20 bytes after it go
through the impl-serde hex encoder (42-byte buffer, GOT call) and write_str. Otherwise serialize_none is inlined
as a push of 0xc0 onto the output Vec, with the grow path through 0x43bd550 and 0x43bd910 (both registered).
There is no skip_serializing_if: None is written as nil.

## Source and controls

driver.rs is the RE-005-i3912-bridge-deposit-struct driver with three additions:

    pub struct ValidatorL1StatusAction { pub v: Option<H160> }   // derive(Serialize), in arms
    ValidatorL1Status(ValidatorL1StatusAction),                  // Action variant
    let mut words: Vec<u64> = black_box(Vec::new());             // reserve device in main
    words.reserve(black_box(7));
    black_box(&words);

controls.py rebuilds no-reserve-device, the driver without the three device lines. It is 508 B and not
relocation-qualified. Node 115 calls the reserve helper with the element size and alignment as arguments (ecx = 1,
r8d = 1). Without a second element type in the build, the rebuild calls a copy with those constants folded in and
drops both moves. The device only gives the helper a caller with a different element type. It is not a claim
about the original source.

## Reproduce

Use a fresh CARGO_TARGET_DIR. The build script requires exactly one rlib per dependency.

    export CARGO_TARGET_DIR=$PWD/work/i3912/target-l1status
    bash research/work-items/RE-005-i3912-tagged-arm-l1status/build.sh work/i3912/arms-l1status-build
    python3 -B research/work-items/RE-005-i3912-tagged-arm-l1status/verify.py --generate work/i3912/arms-l1status-build --self-test
    python3 -B research/work-items/RE-005-i3912-tagged-arm-l1status/controls.py

offline.log holds these commands with their output.
