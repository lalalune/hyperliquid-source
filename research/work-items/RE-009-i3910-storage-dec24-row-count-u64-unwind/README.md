# RE-009 #3910: unwind record of the row tracker probe 0x51eb190

- Target: `artifacts/node/115/hl-node`, Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (parsed as data, never executed).
- Claim: observation. No code window is registered here and no gate changes.

## Result

The build of [the row-count packet](../RE-009-i3910-storage-dec24-row-count-u64/README.md) gives the record of #115:
range, CFA program, CIE, personality, exception table, type entries and `.eh_frame_hdr` entry
([records.json](records.json), [results.tsv](results.tsv)). The checks and the corruption controls are those of
[closure.py](../RE-006-node115-transport-unwind-closure-dec24/closure.py).

The harness holds one more instance that sorts after this one. Without it the entry is the last of its object and gets
other padding. This is a build device, not recovered code.

## Reproduce

    p=research/work-items/RE-009-i3910-storage-dec24-row-count-u64-unwind
    python3 -B $p/verify.py --self-test             (no compiler)
    python3 -B $p/verify.py --rebuild --self-test   (two builds, about one minute)
    python3 -m unittest tests/test_storage_i3910_dec24_row_count_u64_115.py

`offline.log` is the output of the second command.
