# RE-009 #3910 · Account dependency data

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
This supplement places seven complete compiler records from the
[frozen Rust probes](../RE-009-i3910-account-link/README.md). All
2,268 bytes match with zero masked bytes. All rows retain the parent
functions' Storage and vendored-crates attribution.

| Parent function | FDE | LSDA | Switch |
|---|---|---|---|
| Account decoder 0x3262b90 | 0x11d9664, 84 B | 0x2a73f0, 80 B | 0x6ffd00, 1,924 B |
| Pinned read 0x3d5e960 | 0x125d744, 84 B | 0x306048, 16 B | |
| Contract conversion 0x3046600 | 0x11cfcec, 64 B | 0x29b230, 16 B | |

[check.py](check.py) uses the unplaced [compiler export](../RE-009-i3910-account-link/compiler.json)
and the unwind header. It records all section reads used in placement
and rejects any that intersect these seven spans or their three parent
functions. It reads neither linked candidate code nor prior comparison
records. [records.json](records.json) retains the reads, adjacent
witnesses, offsets into [data.bin](data.bin), hashes and controls.

The preceding decoder at 0x32624a0 dispatches through a table at
0x6ffcb8 with an unsigned limit of 17. Its 18 cells end at 0x6ffd00.
The following decoder at 0x32642d0 uses 0x700484 as its first switch
base. This gap exactly fits the 481 PC32 entries in the compiler
section. Each word is computed as the function address plus the object
addend minus the word address. All five table bases lead to decoded
instruction starts in the account object.

Each compiler FDE fits between its two neighbors. Both neighbors point
to the same CIE and use four-byte PC-relative LSDA pointers. Assuming
adjacent exception tables, subtracting the respective compiler sizes
from 0x2a7440, 0x306058 and 0x29b240 gives the three LSDA starts above.
The CIE distance, initial PC and LSDA displacement are computed before
comparison. The shared CIE receives no credit. These are conditional
layout observations for one ELF. No additional code or gate is claimed.

The [offline checks](offline.log) compare every byte, reject both
one-byte start shifts for each range and flip one bit in each byte.
The seven rows also pass an isolated byte_progress.load_coverage run.
A separate disjointness check read the data arrays in both registry
roots and all listed shards at ae37aeb883fc2edc9737440b36bb9758bf886eec.
None of the 142,383 existing #115 data rows overlaps these ranges.

From the repository root with Python 3.12 and Capstone 5.0.7 run

```sh
q=research/work-items/RE-009-i3910-account-data
(cd "$q" && sha256sum -c MANIFEST.sha256)
python3 -B -O "$q/check.py"
```

Use `--write` to regenerate the two evidence files and `--sidecar`
with a scratch path to export the seven proposed rows and evidence
digests. The [compiler notices](../RE-009-i3910-account-link/NOTICES)
apply to the emitted data.
