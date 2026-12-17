# RE-012 #3911 | Which map does each lock factory cleanup release?

Network transport, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Static ELF VAs at 76227bc386072628a68045827125aed493a2dce2.

## Evidence

- Change types: non-ui
- Proof of change: [Full compiler bodies, target bytes and relocations](results.json) extend the [lock profiles](../README.md) comparison with the consuming method and both map cleanups.
- Test results: Two builds agree, 32 pairs of map states and modes per build. All 203 byte mutations, nine field shifts and two swapped placements rejected per build.
- Runtime logs: [Offline tests, caller instructions, table and placement checks](offline.log). No captured execution.

The two calls at 0x5649b06 and 0x5649b60 reach 0x47721f0 through
0x64e5c00. The factory saves R8 in R14 and R9 in R15. On success the
two 32-byte arguments move to capture offsets 24 and 56 alongside
the name at zero and mode at 88. The failure path releases the
observer, then passes R15 to 0x47708f0 and R14 to 0x47702a0.
These are distinct placements of one compiler body. In each,
2^63 selects the tree at +8 via 0x4766c60. The next tag skips the
absent map. Zero capacity skips deallocation. Other valid compact
capacities release 24 times capacity bytes via 0x64df4a0.

The LEA at 0x4772478 references table 0x64965c8. Its RELATIVE
records select 0x476ff50 for destruction, 0x476fe80 for consumption
and 0x4772530 for both borrowing entries. The consuming shim moves
the action to its stack and calls the borrowing body. Both return
and unwind release the policy. If the primary tree release unwinds,
0x476fff6 addresses the secondary map and 0x476fffa calls 0x47708f0.
The name is released last. The enclosing box allocation remains a
caller responsibility.

## Reproduce

Use the two dependency builds from [registry release](../../RE-012-node115-ip-prune/registry-release/README.md#reproduce).
From repository root, Python 3.12.3, Capstone 5 and rustc 1.95.0.

```bash
q=research/work-items/RE-012-node115-lock-profiles/limit-release
python3 -uB "$q/replay.py" work/ia3911a work/ia3911b
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

## Implementation and comparison

[Independent Rust](limits.rs) projects the observed tags, owned
tree, wrapped row storage and 96-byte policy. Tests cross absent,
zero-capacity, wrapped and tree representations independently with
both modes. The borrowed miss and consuming call exercise defaults
and the 48-byte slow-driver key at 0x92a82b. A recording observer
takes the place of 0x1548bb0. Compact lookup uses a linear scan.
The private representation is only for locally constructed values.

Both inline thresholds 150, complete STT_FUNCs against FDEs,
signed S+A-P on zero PLT32 and GOTPCREL fields only, no masks.
Proposed transport registrations in [placed.hex](placed.hex),
offsets in decoded bytes. All are runtime ownership helpers
classified as rust-core, no first-party credit.

| VA | Label | Offset | Raw equal | Placed |
|---|---|---:|---:|---:|
| 0x47702a0 | primary limits | 0 | 53 | 61/61 |
| 0x47708f0 | secondary limits | 61 | 53 | 61/61 |
| 0x476fe80 | consuming shim | 122 | 69 | 81/81 |

The explicit Limits destructor matches. The outer drop glue is
58 bytes. Policy destruction measures 203/209 by extent and compute
544/1203. Preserve these three negatives. The tree implementation,
observer, allocator, exception tables and factory remain outside
the exact comparison. No progress gate. Next resolve the branch
order in the inlined map drops at 0x476ff50.
