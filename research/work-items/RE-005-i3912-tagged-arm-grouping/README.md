# RE-005-i3912-tagged-arm-grouping

Issue 3912, component action-wire, target node 115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

## Result

Grouping::serialize at 0x4220900..0x4220a58, 344 B, matches its exact node 115 FDE extent, relocation-qualified,
in an independent rustc 1.95.0 ThinLTO rebuild: 300/300 non-relocation bytes, 11 relocations. The window is newly
registered. RE-005-i3912-tagged-arm-order recorded this callee as an unmatched lead at 342 B.

The matched Order arm 0x36adf90 calls it directly. Its .rodata relocations bind to the literals na, normalTpsl,
positionTpsl and p. In the same build the Order arm still passes the order packet self-test.

## Observations

The function switches on a 32-bit tag. Three unit variants are written as strings. The fourth writes a one-entry
map with key p and the u32 payload at offset 4. Node 115 loads the payload before it writes the map header. The
serde derive form loads it after the header.

## Source and controls

driver.rs is the Order-arm driver with a hand-written Serialize for Grouping. Its P arm copies the payload first:

    Grouping::P(p) => {
        let p = *p;
        s.serialize_newtype_variant("Grouping", 3, "p", &p)
    }

controls.py rebuilds two other spellings, and both are 342 B and not relocation-qualified:

- serde-derive: the derive form from the order packet.
- manual-without-copy: the same hand-written impl passing p by reference.

The bytes show that the payload is read before the variant is written. Whether the original was hand-written or
went through another type is unknown.

## Reproduce

Use a fresh CARGO_TARGET_DIR. The build script requires exactly one rlib per dependency.

    export CARGO_TARGET_DIR=$PWD/work/i3912/target-grouping
    bash research/work-items/RE-005-i3912-tagged-arm-grouping/build.sh work/i3912/arms-grouping-build
    python3 -B research/work-items/RE-005-i3912-tagged-arm-grouping/verify.py --generate work/i3912/arms-grouping-build --self-test
    python3 -B research/work-items/RE-005-i3912-tagged-arm-grouping/controls.py

offline.log holds these commands with their output.
