# RE-009 #3910 · Unwind records of 21 more storage windows

- Component: `storage`. Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Parsed, never run.
- Toolchain: rustc 1.95.0, thin LTO, overflow checks, x86-64 Linux. Nothing built is run.
- Claim: observation. No code window is registered and no gate changes.

## Question

[The first storage packet](../RE-009-node115-storage-unwind-closure-dec24/README.md) compared six windows and left the
others without a verdict unexamined. `tools/unwind_registry.py` finds no `equal` verdict for 23 more first-party
storage windows. Do the harnesses that compiled their bodies give the unwind record of #115?

## Result

21 of the 23 are equal ([records.json](records.json), [results.tsv](results.tsv)): 14855 code bytes, 1480 FDE bytes and 1117 exception table bytes. The checks and the ten
corruption controls are those of
[closure.py](../RE-006-node115-transport-unwind-closure-dec24/closure.py).

| Harness | Sources | Windows |
| --- | --- | --- |
| `logic-1` | RE-009-node115-storage-abci-logic-byte-matches | `0x16928b0 0x16929b0 0x1692ab0 0x1696b10` |
| `logic-2` | RE-009-node115-storage-abci-logic-wave2-byte-matches | `0x1692ca0 0x1698c00` |
| `logic-3` | RE-009-node115-db-cgu-logic-byte-matches | `0x1692ff0` |
| `tables` | RE-009-i3910-checkpoint-scans, -contract-decoder, -contract-encoder | `0x3d4acf0 0x3d4b410 0x3916520 0x3916360` |
| `frames` | RE-009-i3910-journal-frames, contract record | `0x38dc850` |
| `archive-index` | RE-009-node115-archive-index-read with the patch of RE-009-i3910-archive-number | `0x2698760 0x2698b20` |
| `archive-point` | RE-009-node115-archive-admission with the patch of RE-009-node115-point-reader-shape | `0x2698f40` |
| `keys` | RE-009-node115-block-table-keys | `0x26990d0` |
| `prefix` | RE-009-node115-block-reader-prefix | `0x2697f20` |
| `join-error` | RE-009-node115-archive-join-error | `0x2c7f720` |
| `restore` | RE-009-node115-restore-mode-dispatch | `0x44681e0` |
| `hub-owner` | RE-009-i3910-evm-hub-owners | `0x57c42d0` |
| `forward` | RE-009-i3910-archive-forward | `0x5b57860` |

The Cargo roots in [harness/](harness/) replace every registry package by a crate of this repository; no lock file names
a registry. Some versions differ from those of the source packets:

- `logic-*`: anyhow 1.0.86 for 1.0.105.
- `frames`: serde_core 1.0.228 for 1.0.230.
- `archive-*`: bytes 1.11.1 for 1.12.2 and cpufeatures 0.3.2 for 0.3.1. Where the source packets lock several versions of
  a crate, the root has only those that its smaller feature set needs.

The other roots with a source lock file have the same versions as that file. A window counts only when its code still
equals #115 outside the relocation fields.

## What the harnesses change

LLVM pads the last FDE of an object file to eight bytes and the others to four. In trial builds without a change, seven
windows differed only by those four `DW_CFA_nop` bytes: `0x1692ab0 0x26990d0 0x3d4acf0 0x3d4b410 0x44681e0 0x57c42d0
0x5b57860`. The harness changes the neighbours, never the window's function:

- `tables`, `frames`, `forward`, `keys`, `restore` and `hub-owner` add one function `tail_probe`, which changes the total
  size of the other records. Which form works was found by trial. `frames` and the encoder
  and decoder parts of `tables` have one too; no trial without it is recorded for them.
- `logic-1` renames `checkpoint_dir_for_height` to `dir_for_h`. Functions of an object are ordered by symbol, and the
  padded record of #115 means that this one is the last of its object there.

So the padding shows that such an arrangement gives the record of #115. It does not show the original neighbours.

## Open

- `0x38c2e00` (RE-009-node115-current-evm-snapshot) needs blake3 1.7.0 with its build script. The copy in this repository
  has no build script, so no registry-free build was possible.
- `0x3d4c440` (RE-009-i3923-abci-slot-batch) needs revm-bytecode 43.0.0 from a registry cache. That packet reports equal
  call frame instructions, without trailing nops, and an equal exception table.

Relocation placement, callees and data are separate questions.

## Reproduce

    p=research/work-items/RE-009-node115-storage-4of4-dec24-unwind-wave2
    python3 -B $p/verify.py --self-test             # seconds, no compiler
    python3 -B $p/verify.py --rebuild --self-test   # 13 harnesses twice, 7 minutes on a busy machine
    python3 -m unittest tests/test_storage_4of4_dec24_unwind_wave2_115.py

[offline.log](offline.log) is the output of the second command.
