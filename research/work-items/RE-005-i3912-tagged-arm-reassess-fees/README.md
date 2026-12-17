# RE-005 · tagged `Action::ReassessFees` arm (0x46d72c0)

Issue #3912, component `action-wire`. Target `artifacts/node/115/hl-node` #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual
addresses. The node was only read, never executed.

## Result

One whole FDE, 0x46d72c0..0x46d7389 (201 B), is relocation-qualified against the body that
`driver.rs` compiles for `ReassessFeesAction::serialize` through
`serde::__private::ser::TaggedSerializer` over `&mut rmp_serde::Serializer`: 185/185 bytes outside
relocations are equal, and the 4 relocations go to the same callees as in the node
(0x3d4f6d0, 0x3d50270, 0x41c6110 twice). Both builds of `build.sh` give the same body.
The caller 0x36b1600 calls it at 0x36b2726 after loading the literals `Action`,
`ReassessFees`, `type` and `reassessFees`. This window was not registered before.

## How it was built

`driver.rs` is the batch-7 driver (RE-005-i3912-tagged-arm-newtype-fields) with the stand-in pad
of the `arms` module emptied, compiled with `-Ccodegen-units=7`. Only the block layout of the
epilogue depends on this: with the default codegen units the body is 198 B, and the node
duplicates one store into two predecessors. `offline.log` records the controls:

| Build | Body |
| --- | --- |
| batch-7 driver, default codegen units | 198 B, differs |
| this driver, default codegen units | 198 B, differs |
| this driver, `-Ccodegen-units=6` | 201 B, differs |
| this driver, `-Ccodegen-units=7` (build.sh) | 201 B, relocation-qualified |
| this driver, `-Ccodegen-units=8` | 201 B, relocation-qualified |

Inference, not shown: the codegen-unit arrangement changes the block-frequency estimates that
drive tail duplication. The codegen-unit count is an empirical arrangement for this stand-in
crate. It is not a claim about how the node was built.

`verify.py --build-dir` also checks that both builds still reproduce seven windows registered
by earlier packets: 0x36adf90, 0x36ab7f0, 0x421c8a0, 0x3c29fe0, 0x421cde0, 0x46d57a0 and
0x36ab460. ScheduleCancel 0x44c4360 does not match in this arrangement.

## Reproduce

    CARGO_TARGET_DIR=FRESH_DIR bash research/work-items/RE-005-i3912-tagged-arm-reassess-fees/build.sh work/i3912/arms-reassess-fees-build
    PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-005-i3912-tagged-arm-reassess-fees/verify.py --self-test --build-dir work/i3912/arms-reassess-fees-build
    PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-005-i3912-tagged-arm-reassess-fees/verify.py --self-test

`controls.py BUILD_DIR` compares every `ReassessFeesAction` serializer body in a build with
the node window. The control builds in `offline.log` used the same rustc flags as `build.sh`
with one build each.
