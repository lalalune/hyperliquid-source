# RE-009 #3910 · Unwind records of eight more storage windows

- Component: `storage`. Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Parsed, never run.
- Toolchain: rustc 1.95.0, thin LTO, overflow checks, x86-64 Linux. Nothing built is run.
- Claim: observation. No code window is registered and no gate changes.

## Question

Five `RE-009-i3910-storage-dec24-*` packets matched the code of nine windows and did not compare unwind records. Do
their builds give the records of #115?

## Result

Eight of the nine are equal ([records.json](records.json), [results.tsv](results.tsv)): 7155 code bytes, 620 FDE bytes and
390 exception table bytes. The checks and the ten
corruption controls are those of [closure.py](../RE-006-node115-transport-unwind-closure-dec24/closure.py).

| Harness and source packet | Windows |
| --- | --- |
| `shell-files` | `0x15024a0 0x15028f0 0x1505a50` |
| `snapshot-convert` | `0x22b6070` |
| `snapshot-inplace` | `0x22b6220` |
| `checked-block` | `0x41d5d90` |
| `row-writes` | `0x57c49f0 0x57c5120` |

The harness calls the `build()` of each packet without a change and keeps its folder. No lock file names a registry, and
`shell-files`, the snapshots and `checked-block` do not use Cargo.

## `0x1535fd0` differs

The code of `Shell::wait_inner` and its CFA program equal #115, but one row of the exception table does not:

| Call site | Call | Landing pad in #115 | Landing pad in the build |
| --- | --- | --- | --- |
| `+0x541`, 0x14 bytes | `anyhow::__private::format_err` 0x153dd10 | `+0x577` | `+0x5d9` |

The instruction at `+0x577` is `jmp +0x5d9`, so both do the same. The other 16 rows are equal. #115 thus shares this pad
with the call site `+0x388`, the drop of the `Command`. The spelling of the function's end is therefore not settled by
its code. 28 spellings were tried: four for the block that yields the status, each with seven for the last test. Four
of them keep the code of #115 and all four give the table of the build. The window stays open.

## Open

`0x1535fd0`, and `0x38c2e00` and `0x3d4c440` of
[wave 2](../RE-009-node115-storage-4of4-dec24-unwind-wave2/README.md). Relocation placement, callees and data are
separate questions.

## Reproduce

    p=research/work-items/RE-009-node115-storage-4of4-dec24-unwind-wave3
    python3 -B $p/verify.py --self-test             # seconds, no compiler
    python3 -B $p/verify.py --rebuild --self-test   # 5 harnesses twice, 20 seconds
    python3 -m unittest tests/test_storage_4of4_dec24_unwind_wave3_115.py

[offline.log](offline.log) is the output of the second command.
