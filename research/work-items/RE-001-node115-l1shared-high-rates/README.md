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
