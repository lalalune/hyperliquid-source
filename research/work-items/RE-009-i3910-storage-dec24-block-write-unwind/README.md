# RE-009 #3910: unwind record of the block store 0x5828a30

- Target: `artifacts/node/115/hl-node`, Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (parsed as data, never executed).
- Claim: observation. No code window is registered here and no gate changes.

## Result

The build of [the block-write packet](../RE-009-i3910-storage-dec24-block-write/README.md) gives the record of #115:
range, CFA program, CIE, personality, exception table, type entries and `.eh_frame_hdr` entry
([records.json](records.json), [results.tsv](results.tsv)). The checks and the ten corruption controls are those of
[closure.py](../RE-006-node115-transport-unwind-closure-dec24/closure.py).

At first the CFA program had four bytes of padding too many, because the function was the last one of its object. A
stand-in was renamed so that it sorts after it. This is a build device, not recovered code.

## Reproduce

    p=research/work-items/RE-009-i3910-storage-dec24-block-write-unwind
    python3 -B $p/verify.py --self-test             (no compiler)
    python3 -B $p/verify.py --rebuild --self-test   (two builds, about one minute)
    python3 -m unittest tests/test_storage_i3910_dec24_block_write_115.py

`offline.log` is the output of the second command.
