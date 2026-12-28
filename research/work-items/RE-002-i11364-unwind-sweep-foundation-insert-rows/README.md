# RE-001 #3906 and RE-002 #11364 | Which callers share an insertion?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 16e919f1b91f168f4de2637e95c80469f90ff87c. Static ELF analysis and
offline compilation of the [existing Rust insert harness](../RE-001-node115-l1map-insert-rows/).
No node, visor or harness executable ran.

## Four insertion functions

| Layout model | ELF VA | Bytes | Caller sites | Codegen units, original to selected |
| --- | --- | ---: | --- | --- |
| Address to string | 0x2dbff30 | 1,954 | 0x2c76685 | 20 to 10 |
| Precompile input to outcome | 0x3cda570 | 2,075 | 0x3bcac10, 0x3ee74df | 20 to 15 |
| String to template | 0x3ce1b50 | 2,175 | 0x448dc57, 0x448ed19 | 20 to 10 |
| Address to status | 0x4dd8960 | 1,361 | 0x553b06a, 0x554f25a, 0x58c165f, 0x58c17af | 16 to 10 |

The [two sets of compiler records](records.json) place all 86 operands
using the [registered destinations](../RE-001-node115-agy-foundation-relocation-fields/).
Each build matches all 7,565 bytes after placement. All four original
call frame programs have four additional trailing zero bytes. The selected
build matches range, call frame instructions, CIE, personality, LSDA and
types without trimming. [Only those four frames](results.tsv) enter the
registry. These profiles establish reproducible witnesses. The actual
compiler settings and nominal types remain unknown.

## State offsets in the status callers

The [recording copies](../RE-010-node115-recording-copies/) and
[dispatch evidence](../RE-010-node115-dispatch-arm-emulation/) identify
two contexts for validator status. The [pair comparison](pairs.json)
follows the insertion back through both sets of wrappers.

| First VA | Second VA | Bytes each | Shifted fields | PC-relative operands |
| --- | --- | ---: | ---: | ---: |
| 0x553a870 | 0x554ea60 | 2,141 | 22 | 17 |
| 0x58c1690 | 0x58c1540 | 334 | 3 | 2 |
| 0x5551920 | 0x5551540 | 980 | 2 | 14 |

All first-column state offsets exceed their counterparts by 0xb70. The
map addresses use +0x44f8 and +0x3988. Both long wrappers call the same
insert at +0x7fa, both short wrappers at +0x11f. One long-wrapper call at
+0x5e8 selects the respective helper in the third row. Those helpers use
+0x1330 versus +0x7c0 and +0x14d8 versus +0x968. Their jump tables at
0x926b54 and 0x926b40 both resolve to helper offsets +0x17b, +0x156,
+0xf0, +0x203 and +0x16e. The checker decodes five signed words per table
and checks instruction boundaries. All other reference destinations agree.
The pair checks re-encode displacements at the second VA and apply the
listed state shifts. Every resulting byte and all six unwind fields agree.
These target-to-target comparisons do not register additional functions
or establish the complete state layout.

## Old values and cleanup

Both precompile callers compare the returned tag with 4. Both template
callers can drop the old value via 0x44e3b70. That 628-byte function
matches the cleanup reached at template insert +0x86c (0x3f41380) after
placing ten operands. The cleanup reached at +0x857 (0x3d10f50) also has
628 bytes and the same unwind fields. Its branch at +0x34 reaches +0x6a
instead of +0x6b. This third function remains separate.

## Replay from the repository root

```sh
p=research/work-items/RE-002-i11364-unwind-sweep-foundation-insert-rows
out=$(mktemp -d)
bash "$p/build.sh" "$out/full"
python3 -B "$p/replay.py" --objects "$out/full"
python3 -B "$p/replay.py"
PYTHONPATH=tests:tools python3 -B -m unittest -v tests/test_foundation_insert_rows_115.py tests/test_foundation_entry_frames_115.py tests/test_unwind_registry_115.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The [offline log](offline.log) abbreviates the repository path. The tests
alter state fields, the helper call, each switch entry, a result tag, a
cleanup branch, the control bodies and relocation addends. The original
frames must fail the exact comparison even when the code matches.
