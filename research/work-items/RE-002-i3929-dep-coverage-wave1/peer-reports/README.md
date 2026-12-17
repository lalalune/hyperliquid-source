# RE-002 #3929 · Wave 1 rmp-serde reader collisions

Static Linux x86-64 node #115 evidence, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The DW1 packet verifier failed on the first registered FDE, `0x14b7dc0`,
on both revisions in `tests.log`. The census still contains 122 records.
The registry has 108 direct DW1 owners and 14 same-extent replacements.
Among the direct owners the two reports below repeat 42 whole functions.
The repair checks these exact rows before adding occupied intervals.
It leaves the 14 replacements, prior placement rules and all foreign
registry checks intact.

## Source and target observations

* RE-010-alt-action-deserializers comparison record 29 points to source 25
  at offset 1470860. Its bytes, symbol stem and every relocation agree
  with DW1 record 0, `rmp_serde::decode::any_num`. FDE `0xcac8f8` covers
  `[0x14b7dc0,0x14b804d)`. The compiler body starts with digest `9137dd24`
  and the ELF slice with `4dfb3acc`. They match at 623 of 653 bytes before
  the original relocation check. The same proof holds for 42 decoder
  records across 15 `any_num` and 27 `any_inner` functions.
* Three of these functions also occur in RE-002-node115-elf-rmp-action-readers.
  That packet sets `own` by role and absence from the previous two reader
  reports in its `replay.py`. All three flags are true. Registry inspection
  independently finds just the DW1 owner on each interval. The reader models
  match the compiler bytes, the 21 four-byte field positions and kinds,
  and the ELF body digest. All three have 899 bytes outside those fields.

| DW1 | Start | Decoder record | Action record / model | First table | Raw match |
| --- | --- | --- | --- | --- | --- |
| 58 | 0x33f1200 | 3982 | 827 / 258 | 0x77241c | 902/983 |
| 68 | 0x3485df0 | 4699 | 891 / 256 | 0x78da28 | 901/983 |
| 114 | 0x4c201a0 | 7750 | 2434 / 257 | 0x90c7b0 | 908/983 |

The five differing PC32 addends per function are relative to a common
base in DW1. For the signed ELF displacement D at address P, the reader
table is at P + D + 4. P + D minus the DW1 addend must equal the first
table address in the same function. For example at offset 116, DW1 uses
208 and the reader uses -4, putting the table 212 bytes after the first.
The replay resolves all six tables per function from `.rodata` and compares
each table-relative jump against its model and the FDE bounds. This is
399 entries across 18 references, including overlapping table suffixes.
No extra bytes are masked.

## Replay

From the repository root with Python 3.12.3 and the authenticated ELF,

```sh
p=research/work-items/RE-002-i3929-dep-coverage-wave1/peer-reports
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/replay.py"
PYTHONPATH="$PWD:$PWD/tools:$PWD/tests" python3 -B -m unittest -v test_audit_i3929_dep_coverage_wave1_115
```

An optional output path writes the hash-checked TSV. Columns are report
path, record index, source locator, DW1 index, ID, start, end, FDE, compiler
SHA-256 and ELF slice SHA-256. Indices are zero-based. The packet reuses
the RMP reader evidence path and digest checks. The 48 detached controls
change report bytes, path, target, pin, either boundary, owner fields,
source and relocation pointers, unmasked code, decoder source offsets or
fields, reader flags or equality counts, jump targets and DW1 addends.

Matching generic compiler inputs cannot identify a unique caller or visitor.
The ELF is used to verify table bindings. This adds no independent linker
prediction, source attribution, registry coverage or first-party credit.
No captured executable or compiler rebuild was run.
