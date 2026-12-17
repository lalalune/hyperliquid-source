# RE-005-i3912-tagged-arm-builder

Issue 3912, component action-wire, target node 115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

## Result

The Order builder payload serializer at 0x36ae780..0x36ae927, 423 B, matches its exact node 115 FDE extent,
relocation-qualified, in an independent rustc 1.95.0 ThinLTO rebuild: 375/375 non-relocation bytes, 12
relocations. The window is newly registered. Its only direct caller is the matched Order arm 0x36adf90
(call at 0x36ae097). Its .rodata relocations bind to the keys b, f and s.

In the same build the BuilderShare element serializer 0x36ad180 (303 B, already registered by
RE-010-alt-action-serializers), Grouping::serialize 0x4220900 and the Order arm 0x36adf90 also match.
Only the new 423 B window is credited here.

## Observations

The function writes a map with key b (the 20-byte address, hex-encoded through impl-serde), key f (a u64 written
through the rmp integer writer 0x3d517e0) and, when the share vector is non-empty, key s (a sequence of 32-byte
BuilderShare elements written by 0x414c740). The map length is 2 or 3 depending on the vector length.

## Source and controls

driver.rs is the Order-arm driver from RE-005-i3912-tagged-arm-grouping with the builder stand-in replaced by:

    pub struct Epoch(pub u64);
    pub struct BuilderShare { pub b: H160, pub s: Epoch }
    pub struct Builder { pub b: H160, pub f: Epoch,
        #[serde(skip_serializing_if = "Vec::is_empty")] pub s: Vec<BuilderShare> }

All three derive Serialize. Epoch follows the newtype of the same name in src/node115-alt-trading-action-serialize.

controls.py rebuilds two other spellings, and neither is relocation-qualified:

- fee-bare-u64: f as a plain u64. The rebuild loads f early and is 427 B.
- shares-option-vec: s as Option<Vec<BuilderShare>> skipped when None, as the alt crate models it. 424 B.

The bytes show that the fee goes through a newtype and that the share list is skipped on an empty length. The
original type names are not in the binary; Epoch and BuilderShare are the names used by the alt crate.

## Reproduce

Use a fresh CARGO_TARGET_DIR. The build script requires exactly one rlib per dependency.

    export CARGO_TARGET_DIR=$PWD/work/i3912/target-builder
    bash research/work-items/RE-005-i3912-tagged-arm-builder/build.sh work/i3912/arms-builder-build
    python3 -B research/work-items/RE-005-i3912-tagged-arm-builder/verify.py --generate work/i3912/arms-builder-build --self-test
    python3 -B research/work-items/RE-005-i3912-tagged-arm-builder/controls.py

offline.log holds these commands with their output.
