# Rayon scan helper with 40-byte rows, 0x3ebd5a0 (#3912)

Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static
analysis only; the captured node was never executed.

## Result

| Address | Bytes | Outside relocations | Raw-equal | Component |
| --- | --- | --- | --- | --- |
| 0x3ebd5a0 | 622 | 586/586 | 586/622 | assets |

One window, 622 bytes, newly registered in `research/byte-windows/i3912-scan-helper-40b-rows.json`. The 9
relocation fields are the probe own relocations; their values are not compared.

## What the code is

`rayon 1.10.0 bridge_producer_consumer::helper` for an `IndexMap` scan, `par_iter` then `filter_map` over buckets of
0x70 bytes, collected through `ListVecFolder` into 40-byte rows of alignment 8 without drop. Its fold, `fold_with`
0x3914b40, is registered from source by [RE-007-p15-scan-folds](../RE-007-p15-scan-folds/README.md). Chain observed
in the disassembly: par_extend 0x3d9d170 calls the helper; 0x3d9d170 is called only from the L1Map collect 0x3c6ddd0,
whose only direct caller is 0x3bf4430. Component `assets` follows RE-007-p15-scan-folds, where 0x3c6ddd0 is an assets
lead in the owner table; that attribution is an inference by caller, not a proved location.

Against the already registered sibling 0x3ebfb40, with 20-byte rows of alignment 1, the target body differs in 24
bytes: the empty vector pointer, 8 instead of 1, the free size, cap*40 instead of cap*20, and displacements.

## Source and devices

`probe/` is an unchanged copy of `RE-007-p15-scan-folds/probe`, itself derived from
[RE-007-i3912-scan-bridge-helpers](../RE-007-i3912-scan-bridge-helpers/README.md), copied so this packet does not
depend on another packet staying the same. Its codegen-units = 8 is a build device recorded there. Closures and row
fields are stand-ins; this helper body sees only the bucket stride, the row size and alignment, and the row drop.

## Reproduce

    python3 research/work-items/RE-007-i3912-scan-helper-40b-rows/check.py --out OUTDIR
    python3 tools/run_tests.py --only tests/test_i3912_scan_helper_40b_rows.py

`offline.log` holds the commands and output of the `--write` run and of the replay.
