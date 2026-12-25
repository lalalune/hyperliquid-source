# RE-004 #3913: fees windows compiled with the panic Locations of #115

Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data and never run.
rustc 1.95.0, `--target x86_64-unknown-linux-gnu`, offline. Nothing is linked or run.

## Question

`RE-004-i3913-fees-relocations-final` left 120 fields open because #115 has another first-party panic Location there than the source of the body.
Three stake gates (0x2c59480, 0x55cf5d0, 0x55cfa30) had the same fault and were not filled at all, and 0x36ccc20 had stand-in field types.
Do the same functions still compile to the code of #115 when their overflow reports and checks sit where #115 has them?

## Result

Yes, for 35 windows (64,980 bytes). Every byte outside 1,074 relocation fields is equal. 120 fields reach a first-party Location with the complete path, line and
column of #115. In each of the 31 windows with open Locations their number is the number of fields that were open. 468 fields have compiled content that was compared; 21 have none:
18 jump tables, which the relocation engine checks by their entries, and three formatting constants of the precompiled `core` in 0x36ccc20.

| windows | source | first-party Locations |
| --- | --- | --- |
| 0x22f06c0, 0x276d1d0, 0x5b012a0, 0x5b015a0 | RE-004-node115-rolling-window-twins | `l1/src/qtys/impl_ntl.rs:682:1` |
| 0x2a8ae60, 0x2a8b0a0, 0x56195a0, 0x561dba0 | src/node115-fees/src/volume_fold.rs | `l1/src/qtys/impl_ntl.rs:682:1`, `l1/src/raw_vlm.rs:17:21`, `l1/src/scaled_vlm.rs:16:21` |
| 0x2beafb0, 0x54c2af0, 0x54c4510 | RE-004-fees-update-triplets | `l1/src/qtys/impl_ntl.rs:682:1`, `l1/src/qtys/mod.rs:835:1`, `l1/src/scaled_vlm.rs:16:21` |
| 0x2c59480 | RE-004-node115-fees-stake-gate | `l1/src/qtys/impl_ntl.rs:682:1`, `l1/src/qtys/mod.rs:835:1` |
| 0x36ccc20 | RE-004-node115-fees-data-objects | none |
| 0x3876290 | RE-004-node115-fees-solvency-leaf | `l1/src/qtys/impl_ntl.rs:16:1`, `l1/src/qtys/impl_ntl.rs:6:1`, `l1/src/qtys/mod.rs:847:1` |
| 0x3c154d0, 0x3c15810 | RE-004-node115-stake-delta | `l1/src/qtys/impl_ntl.rs:682:1` |
| 0x3c15ba0 | RE-004-node115-fees-perp-quote-exact | `l1/src/qtys/impl_ntl.rs:70:1`, `l1/src/qtys/mod.rs:833:1`, `l1/src/qtys/mod.rs:847:1` |
| 0x3c16680 | RE-004-node115-fees-spot-quote-exact | `l1/src/qtys/impl_ntl.rs:70:1`, `l1/src/qtys/mod.rs:833:1`, `l1/src/qtys/mod.rs:847:1` |
| 0x3c17390 | RE-004-node115-referral-volume | `l1/src/qtys/impl_ntl.rs:682:1` |
| 0x3c17590 | RE-004-node115-set-referrer | `base/src/l1_map/entry.rs:64:17` |
| 0x3c17fc0 | RE-004-node115-reward-writer | `l1/src/qtys/mod.rs:835:1` |
| 0x3c193d0 | RE-004-node115-fees-register-referrer-exact | `base/src/l1_map/entry.rs:64:17`, `l1/src/qtys/impl_ntl.rs:682:1` |
| 0x3c1a250, 0x3c1a3f0 | src/node115-fees/indexed-credit | `l1/src/qtys/impl_ntl.rs:682:1`, `l1/src/qtys/mod.rs:835:1` |
| 0x3c1a510 | RE-004-node115-approve-builder-fee | `base/src/l1_map/entry.rs:64:17` |
| 0x3c1ae50 | RE-004-node115-fees-distribution | `l1/src/qtys/impl_wei.rs:6:1`, `l1/src/qtys/mod.rs:835:1` |
| 0x3c1ec40 | src/node115-fees/src/referral_total.rs | `l1/src/qtys/impl_ntl.rs:682:1` |
| 0x44896f0 | RE-004-node115-fees-volume-writer | `l1/src/qtys/impl_ntl.rs:682:1`, `l1/src/qtys/mod.rs:847:1` |
| 0x46a6860 | RE-004-i3913-fees-scaling-location (its object) | `l1/src/fees/compute.rs:45:42` |
| 0x54c6f10, 0x54c7b10 | RE-004-node115-fees-reassess | `l1/src/qtys/impl_ntl.rs:682:1`, `l1/src/qtys/mod.rs:835:1` |
| 0x5569580, 0x5569c10 | RE-004-node115-schedule-request | `l1/src/qtys/impl_ntl.rs:682:1`, `l1/src/raw_vlm.rs:17:21`, `l1/src/scaled_vlm.rs:16:21` |
| 0x55cf5d0, 0x55cfa30 | RE-004-node115-fees-stake-gate | `l1/src/qtys/mod.rs:835:1` |

## How the sources differ from the older ones

`sources.py` copies the older source and moves its overflow report or its checked conversion, unchanged, into an `#[inline(always)]` function in a file with the path of #115,
at that line and column. Blank lines fill the file. The operation, its order and the rest of the code stay as they were. In three cases the edit is another:

- `update-triplets` already had files with these paths; only blank lines were added.
- 0x46a6860 is the object of `RE-004-i3913-fees-scaling-location`, where the path panics in the function itself.
- 0x36ccc20 is compiled from `RE-004-node115-fees-data-objects/harness`, which has `&Vec<f64>`, `f64` and `Discount` as field types. `vtables.py` compares the methods behind its four
  `Debug` vtables: three are compiled and equal #115 (205, 293 and 127 bytes), the fourth is `core`'s `f64` method, registered under that name.

## What this does and does not show

- **Observed:** code, constants, Locations. **Read from #115 and arranged:** each path, line and column. Their equality is therefore no evidence for the rest of those files. What does not follow from
  the arrangement is that one place serves all these uses: in #115, for example, `impl_ntl.rs:682:1` is reached from 59 fields of these windows.
- No build uses an LLVM option. 0x3c17390 was first built with `-Cllvm-args=-import-instr-limit=40`, taken over from `RE-004-node115-referral-volume`. Without it, rustc gives the same 512 bytes and the same
  relocations with 2, 4, 8 and 16 codegen units; with one unit the function has 672 bytes. `build.sh` no longer has the option. `bodies.bin` and `records.json` did not change.
- 0x3674670 is not here. Its older body needs `-Cllvm-args=-unswitch-threshold=200` and has other Locations.
- `cc` and `libc` are pinned to releases that were on this machine (`PINS` in `sources.py`). They give no code to these functions.
- Some harnesses take their unit count from the older packet. Unit counts are a means to get the code, not a finding about the node.
- Each source was built once.

## A fault that was found on the way

The first version of `census.py` recorded constants that rustc exports between codegen units (`anon.*`) by name only. 69 fields would have passed without a look at their content, 23 of them first-party
Locations. They are now resolved through the object that defines them, and a constant known by name only is refused. The packet that this script extends (`RE-004-i3913-fees-right-instances`) has no such field.

The older table named `RE-004-fees-indexed-distribution` as the source of 0x3c1ae50. That source never matched (1,264 of 1,320 bytes); the registered body came from `RE-004-node115-fees-distribution`, which is used here.

## Reproduce

```sh
P=research/work-items/RE-004-i3913-fees-right-locations
python3 $P/census.py --check
python3 $P/vtables.py --check
CARGO_TARGET_DIR=/tmp/t $P/build.sh /tmp/objects && python3 $P/census.py --objects /tmp/objects   # writes records.json and bodies.bin again
python3 -m unittest tests.test_fees_right_locations_115
```
