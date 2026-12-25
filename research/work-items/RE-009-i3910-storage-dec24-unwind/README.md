# RE-009 #3910: unwind records of six more matched windows

- Target: `artifacts/node/115/hl-node`, Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (parsed as data, never executed).
- Toolchain: rustc 1.95.0, ThinLTO, overflow checks. No registry crate.
- Claim: observation. No code window is registered and no gate changes.

## Question

The packets below matched the code of six windows. Five had no comparison of unwind records, and `0x1535fd0` was left
open by [wave 3](../RE-009-node115-storage-4of4-dec24-unwind-wave3/README.md). Do the builds give the records of #115?

## Result

All six are equal ([records.json](records.json), [results.tsv](results.tsv)): range, CFA program, CIE, personality,
exception table, type entries and `.eh_frame_hdr` entry. The checks and the ten corruption controls are those of
[closure.py](../RE-006-node115-transport-unwind-closure-dec24/closure.py).

| Harness and source packet | Windows |
| --- | --- |
| [shell-files](../RE-009-i3910-storage-dec24-shell-files/README.md) | `0x1535fd0` |
| [par-collect](../RE-009-i3910-storage-dec24-par-collect/README.md) | `0x231e880 0x231eb90 0x231ef30` |
| [range-scan](../RE-009-i3910-storage-dec24-range-scan/README.md) | `0x2698000` |
| [evm-state-commit](../RE-009-i3910-storage-dec24-evm-state-commit/README.md) | `0x38c3240` |

`0x38c3240` is on the #3910 storage list but registered as `evm`, hence the label `storage+evm` in the table.

## `0x1535fd0` needed a change

In #115 the last `format_err` call shares its landing pad with the two drops of the `Command`; in the build it shared the
pad of the failed vector allocation. The pad follows from what is still in scope at a call. With the argument vector
declared before the block that runs the command, not in it, the last call has the pad of #115 and the code is unchanged.
Ten other spellings that keep the code did not change the pad. The `arguments()` call may stand before the block or in
it: code and records are the same, so its place stays open.

## `0x38c3240` needed a change

Its code matched, but its records did not. The harness was changed in two places, and the code stayed the same:

- One call-site row began at `+0x2db`, in #115 it begins at `+0x2ae`. The stand-in for `0x3c27ba0` (removal of an
  account) could not unwind, so its call had no row. It now drops a boxed trait object, which may unwind.
- The CFA program had four bytes of padding too many, because the function was the last one of its object. The stand-in
  now sits in an `impl` block of its own, whose symbol sorts after it. This is a build device, not recovered code.

## Open

`0x38c2e00` and `0x3d4c440` of [wave 2](../RE-009-node115-storage-4of4-dec24-unwind-wave2/README.md). Relocation placement, callees and data are
separate questions.

## Reproduce

    p=research/work-items/RE-009-i3910-storage-dec24-unwind
    python3 -B $p/verify.py --self-test             (no compiler)
    python3 -B $p/verify.py --rebuild --self-test   (four harnesses, each built twice)
    python3 -m unittest tests/test_storage_i3910_dec24_unwind_115.py

`offline.log` is the output of the second command.
