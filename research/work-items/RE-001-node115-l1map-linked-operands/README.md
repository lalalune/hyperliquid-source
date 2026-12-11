# Node #115 Foundation L1Map linked operands

Issue #3906, RE-001 / RE-002. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The [57-window L1Map packet](../RE-012-node115-wave20-fp-base-node-forks-census/README.md)
came from commit `833b493967f876b421e362e56afa7b071d538fcb`. Its licensed
source, manifests, records and compiled bodies are preserved. For inclusion
on main each recorded body was rebuilt with rustc 1.95.0 and independently
compared against the authenticated node, its FDE and the previous registry.
All 57 ranges are disjoint. Together they cover 19,226 bytes, with 18,142
raw-equal bytes and 1,180 bytes occupied by recorded relocation fields.
All 18,046 bytes outside those fields agree. A raw-equal byte can occur within
a relocation field.

## Where the operands lead

The root opcodes can agree even when a callee, diagnostic, or data object
differs. [operands.tsv](operands.tsv) lists the source symbol of every
object relocation, the linked operand VA and the final destination of each
GOT binding. The field address points to the four-byte displacement. The
source and target sizes refer to a helper body when available. The final
column retains the actual diagnostic coordinates or another check result.

| Evidence from the 57 complete roots | Operand sites | Distinct linked destinations |
| --- | ---: | ---: |
| PLT32 helper with a different source section and target FDE length | 109 | 104 |
| PLT32 helper agreeing outside its own relocation fields | 1 | 1 |
| PLT32 unwind import with the same dynamic symbol name | 2 | 1 |
| GOTPCREL core helper with agreeing source and registered target name | 63 | 2 |
| PC32 literal with equal bytes for its full source-section length | 60 | 4 |
| PC32 panic location with different source filename or coordinates | 60 | 5 |

Of the 112 direct references, one pairs a 758-byte compiled
`VecDeque::wrap_copy` body with the complete target FDE at 0x45767a0 from
root 0x3f1a2e0. Its raw and relocation-field counts are retained in the row.
Two other direct references reach the same PLT stub at 0x63f0a50. Its jump
slot 0x64ee178 names `_Unwind_Resume` in the dynamic symbol table.
The 63 GOT operands resolve to two registered core bodies, 60 to
`expect_failed` and three to `panic_in_cleanup`.

An example of the remaining gap is root 0x24214d0. One paired source
`VacantEntry::insert_entry` body occupies 5,293 bytes, while the target
destination at 0x26d7500 has a 473-byte FDE. Another paired source body
occupies 316 bytes against 320 at 0x24bf320. The method names on the
source side describe the compiled carriers. They do not establish the
native generic types or the cause of a size difference. The harness reports
its own source file for the diagnostic locations, where the target reports
`base/src/l1_map/entry.rs`.

## Offline reproduction

From the repository root, with rustc 1.95.0, LLVM readobj 23.1.3, Python 3
and the authenticated artifact present, run the following commands. The
extractor compiles the harness using its repository-relative source path so
diagnostic names are reproducible across checkouts.

```sh
root_packet=research/work-items/RE-012-node115-wave20-fp-base-node-forks-census
linked_packet=research/work-items/RE-001-node115-l1map-linked-operands
(cd "$root_packet" && sha256sum -c MANIFEST.sha256)
python3 "$root_packet/census.py" --verify --rebuild
python3 "$linked_packet/check.py" | diff - "$linked_packet/operands.tsv"
python3 -m unittest discover -s tests -p 'test_first_party_byte_census_115.py'
python3 -m unittest discover -s tests -p 'test_byte_progress_snapshot.py'
python3 -m unittest discover -s tests -p 'test_node115_catalogue.py'
make catalogue-check
```

The helper match, literals and symbols add no separate byte-window credit.
The registered Foundation selection grows from 219 windows to 276 and from
40,188 to 59,414 bytes. Its full byte denominator, native carrier types,
transitive helper identity, data and unwind closure remain open. Node #115
was inspected statically.
