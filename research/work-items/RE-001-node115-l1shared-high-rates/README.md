# RE-001 #3914 · PriorityRate and Decibps Debug

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Review base `b4817022ae0737c414368847ad8a44fc441a6828`.
This replaces placed credit on four existing upper l1-shared entries.
No new ranges or gate changes.

## Finding

At `0x51f5840`, the pointer resolves to `0x91fda9`. The next 17 bytes
spell `PriorityRateLimit`, but the immediate length in EDX is **12**.
The writer receives `PriorityRate`. The original
[RE-007 record](../RE-007-node115-stream-e2-debug-byte-matches/records.json)
already named PriorityRate in its compiled section. Its longer rodata
anchor and inherited registry label describe the surrounding pool.
The label is preserved as the earlier census identifier. The source
kind and the new records report the effective name.

| Outer FDE | Printed name | Integer Debug target | Read width |
| --- | --- | --- | --- |
| 0x50d8a20 | PriorityRate | 0x5615840 | 32 bits |
| 0x51f5840 | PriorityRate | 0x5615840 | 32 bits |
| 0x53d4ce0 | Decibps | 0x5615db0 | 64 bits |
| 0x5960b20 | Decibps | 0x5615db0 | 64 bits |

The integer helpers read DWORD at +35 and QWORD at +35 respectively.
The same inner function handles the plain and alternate branches of
each outer body. The [earlier probe](../RE-007-node115-stream-e2-debug-byte-matches/main.rs)
used u64 for both fields. The new probe infers u32 and u64 from
matching the complete integer formatters outside their own relocations.
An equivalent representation such as usize for the latter remains possible.

## Evidence

Change types: non-ui

Test results: Run with Python 3.12.3, GNU binutils 2.42 and rustc 1.95.0
(59807616e) from the repository root. This std-only probe has no Cargo
dependencies. No captured executable or probe is run.

```sh
d=research/work-items/RE-001-node115-l1shared-high-rates
python3 -B "$d/verify.py"
python3 -B -O -m unittest -v tests/test_l1_shared_high_rates_115.py
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

Proof of change: Two isolated ThinLTO builds agree on the four unmodified
object sections and linked results. Each has five literal LEAs, a
PadAdapter vtable LEA and two direct calls. We verify the six PC32
and two PLT32 records per body, linked expressions, instruction forms,
literal lengths and bytes, and decoded destinations in both ELFs. The
stripped node retains no static text relocations. The vtable at
`0x64078f8` has a null drop slot, size 24, alignment 8 and three verified
Write method pointers. The registry now counts **1,057/1,178 raw
bytes** in place of 1,140, and **1,050/1,050 non-relocation bytes**.
The original census stays linked as attribution evidence.

Runtime logs: [offline.log](offline.log) and [records.json](records.json)
include per-site raw differences and results from a third build with
PriorityRate widened to u64. The mutant matches outside all eight
outer fields yet calls a 421-byte formatter instead of the required
419-byte one. Another 76 controls reject wrong kinds, redirected
displacements, wrong field widths, swapped callbacks and incorrect
string lengths. A check of content alone initially accepted a shift
inside adjacent opening parentheses at `0x46e7c4` and `0x46e7c5`.
The verifier also checks each exact node address.

Caller-provided writers, transitive relocations inside helper functions,
unwind actions and wider domain semantics remain open. No helper FDE
receives additional comparison credit.

## RE-001 #3914 follow-up on the two lower Decibps slots

[dispatch.py](dispatch.py) checks the low pair and the four upper functions
together against the same node #115 digest. It follows the references at
`0x64526c0+24` and `0x6452ba8+24` from the
[fmt vtable packet](../RE-001-i3914-l1-shared-fmt-vtables/README.md).
The first reaches `0x2c7c7e0` and loads through the supplied pointer.
The second reaches `0x2e21fb0` and takes the field address directly.
Both pass the same seven bytes from separate locations, `0x60e186` and
`0x617353`. Both call `0x24a6610`, a second copy of the u64 Debug body
at `0x5615db0`. Supplying 2^32 yields 4294967296 on all four Decibps
paths and zero on both PriorityRate controls.

The [object comparison](dispatch.tsv) uses two unlinked ThinLTO objects
from a fresh build of probe.rs with the original flags. It compares
the six wrappers, three integer bodies, three PadAdapter methods and
pad_integral. Across those 13 FDEs, 4,746 of 5,037 bytes agree raw and
all 4,729 bytes outside the object relocation fields agree. The final
column gives the offset and width of each excluded field. All 13
unwind records compare equal. [The 66 operands](dispatch-fields.tsv)
include the 24 PC32 fields marked unrecorded for Decibps in the earlier
five-component audit. Section offsets for the two hex digit tables
matter because they occupy slices of a larger object. Both indirect
integer calls use `0x64dfa00`, which binds to pad_integral at `0x167e9d0`.
The 11 relocations in the four core callees remain outside this check.

[Static interpreter results](dispatch-writes.tsv) record every successful
write boundary for 16 inputs in decimal, lower and upper hex with and
without alternate formatting. Only the final caller-supplied write_str
is modeled. The alternate path calls the target PadAdapter, adds four
spaces and ends the field with a comma and newline. Both alternate hex
modes emit a lowercase `0x` prefix. All 3,072 separate write failures
stop immediately with AL equal to one and no later write. These are
synthetic formatter states, with no requested field width or precision.
The tests establish debug output and error propagation. They leave
monetary units and the concrete original type definitions open.

```sh
python3 -B research/work-items/RE-001-node115-l1shared-high-rates/dispatch.py
python3 -B -m unittest discover -s tests -v -p test_l1_shared_high_rates_115.py
```

[Offline log](dispatch.log). No window or acceptance gate changes.
