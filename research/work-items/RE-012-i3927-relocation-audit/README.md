# RE-012 #3927: every relocation field of the compared node-runtime windows

- Issue: #3927 (node-runtime), relocation part of the identity gate
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data and never run
- Claim status: observation. What is registered is a snapshot of the registries (main e795413cbe with
  [the Locations](../RE-012-i3927-node-src-locations/README.md) and
  [the templates](../RE-012-i3927-format-templates/README.md) of the same change)
- Scope included: the 837 windows of `node-runtime` without a dependency tag
- Scope excluded: the 53 counted functions without a window, and the dependency windows
- Question: does every difference between a rebuilt body and #115 lie in a relocation field of the rebuilt code, does each such
  field sit on an operand of its type in #115, and what does it reach there?

## Result

| Check | Result |
| --- | ---: |
| Windows, bytes | 834, 610,104 |
| Extent is one FDE and decodes completely | 834 |
| Rebuilt body equal to #115 | 195 |
| Fields (PLT32 5,067, PC32 4,267, GOTPCREL 4,014, GOTPCRELX 396, thread-local 19, without a type 1,206) | 14,969 |
| Fields on an operand of their type | 14,969 |
| Bytes that differ from #115, all in such a field | 44,310 |
| Direct calls and jumps, all to the start of an FDE | all |
| Addresses that a packet recorded for a field, equal to the address in #115 | 3,299 of 3,299 |
| Symbols of `core`, `alloc`, `std` and C, each at one address in all windows | 73 |
| Windows where a field has no row | 4 |

The four are `0x2aaa360`, `0x2aaf620`, `0x2cbfc40` and `0x2df6a20` of
[RE-012-node115-node-error-release](../RE-012-node115-node-error-release/README.md). They compare the output of a linker with
#115, are equal in every byte, and have no list of fields. So nothing contradicts a registered comparison.

Three windows are not in the table, because their rebuilt body has another size: the listener bind polls `0x2a64130` and
`0x2b905a0` (2,429 bytes for 2,727 and 2,722) and the profiled lock `0x4fcb590` (2,261 for 2,248). They have no credit now.

The seven GOT loads of a thread-local offset (`R_X86_64_GOTTPOFF`, 11 fields) are not loads in #115. The linker made each a
`mov` of the offset itself, so up to three bytes before the field differ as well. The offset is inside `PT_TLS`.

## What the fields reach

| Object | Distinct | Registered | Without a window |
| --- | ---: | ---: | ---: |
| Functions, directly or through `.got` | 1,829 | 1,804 | 25 (41,817 B) |
| `.data.rel.ro` | 452 | 380 | 72 |
| `.rodata` | 832 | 512 | 320 |
| `.data` | 17 | 4 | 13 |

Before this change it was about 285 in `.data.rel.ro` and 453 in `.rodata`. `records.json` has the 25 functions.

## State of the identity gate

The kinds of evidence with which #3907 was closed, for the first-party windows of node-runtime:

| Kind | State |
| --- | --- |
| Closed list of functions | done: 889 ([inventory](../RE-012-node115-node-runtime-function-inventory/README.md)) |
| Functions compared | 53 of the 889 (443,282 B) have no window, and the three above no credit |
| Relocation fields against the target | done here for the compared windows |
| Call targets registered | 1,804 of 1,829; 25 missing |
| Referenced data registered | 896 of 1,301; 405 missing |
| Unwind and exception records | 678 of 837 equal; 135 without a verdict, 24 differ (22 only in padding) |

## Method

[verify.py](verify.py) takes the rows of each window from its `relocations`, else from its `prior_candidate`, else from its
evidence file. To them it adds the fields that the packet had already filled in the rebuilt bytes (1,720), which some packets
list as bare offsets: these are the 1,206 without a type, of which only the position is checked. The parser of the ELF file, the
unwind table and the operands is that of the
[serialization audit](../RE-005-node115-serialization-relocation-audit/README.md). It notices eight changed inputs: a field moved by
a byte, two wrong types, a wrong recorded address, a missing row, an extent one byte short, a different byte outside the
fields, and a call into the middle of a function.

## Limits

- That a field reaches a registered window does not show that the callee is the one the rebuilt code names. Only 2,856 rows
  have a symbol, and most symbols are private to a build.
- The contents of the data are not compared here.
- `records.json` holds the rows at the snapshot. Run `--snapshot` again after windows change; the test uses the stored rows.
- No window or gate changes.

## Reproduce

```sh
P=research/work-items/RE-012-i3927-relocation-audit
python3 -B $P/verify.py --list
python3 -m unittest tests.test_node_runtime_relocation_audit_115
(cd $P && sha256sum -c MANIFEST.sha256)
```

It needs Python 3 with capstone and pyelftools. [offline.log](offline.log) has the output.
