# RE-012 #3927 · Boxed gossip connection polls

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Addresses are original ELF VAs. The question is whether the two listener
methods can reproduce both the temporary cleanup and the outer future
cleanup in #115. The captured node and the probe executables were never run.

## Observations

The [admission comparison](../RE-012-i3927-connection-admission/README.md)
preserves the earlier 2,388 and 3,052 byte builds. Its vtables link the
producers to the following complete 3,038 byte FDEs. Each has 568 decoded
instructions and 37 LSDA call-site ranges.

| Producer | Vtable | Poll | Child flag | Equal bytes before placement | After |
| --- | --- | --- | ---: | ---: | ---: |
| 0x2ad5600 | 0x64478d8 | 0x2ad5980 | 0 | 2,738 | 3,038 |
| 0x2ad5280 | 0x64478b8 | 0x2ad6560 | 1 | 2,736 | 3,038 |

Both polls store the child flag and initial state at +0x833. The call to
0x2d4d540 at +0x769 unwinds to +0xa40. This pad tries to unlock the writer
and can call the slow unlock at +0xa83. A second exception at that call or
at +0xa5f, +0xa6a or +0xa77 goes to +0xa8b. The instruction there calls
through 0x64df4c0 to 0x1680cab. The accept cleanup at +0xa99 uses a
different pad at +0xbd8 with the same destination. The old probe shared
one pad across both groups. The distinction matters for the LSDA even
when both paths abort.

## Reconstruction choices

[compiler.py](compiler.py) compiles the [Rust probe](../RE-012-i3927-connection-admission/poll.rs)
and requires its complete earlier tuned object records before changing
post-ThinLTO IR. The probe still uses opaque channel tails and child work.
The following choices are hypotheses about optimization and inlining.

* The cleanup decrements can use the pointers already stored in two local
  Arc cells. The first poll forwards both values. The second forwards the
  pair member but keeps the peer reload at +0x3fa from stack +0x48.
* Moving one independent scalar PHI after three other channel PHIs changes
  the spill choice. All four retain the same values and predecessors.
* Three exceptional paths reach the same outer cleanup after passing only
  exception values and ending temporary storage lifetimes. They can enter
  one pad because no subsequent code reads those dead temporaries. The
  inner cleanup gets a separate copy of the double-panic handler. No
  destructor or lock operation is bypassed.

LLVM verifies the IR before emitting the object. The [raw compiler output](compiler.json)
includes every relocation and the unwind records. [verify.py](verify.py)
replays the earlier caller, table, scheduler and operand checks. It reuses
74 recorded destinations per poll and the existing panic binding for the
additional call. Each body has 22 PLT32, 46 GOTPCREL and seven PC32
references. One GOTTPOFF load at +0x83d relaxes to a register-preserving
immediate of -0x1130 for the Tokio context. There are 2,731 fixed bytes per
body, 304 bytes of fields and three bytes in the TLS instruction prefix.
The [placements](records.json) compare without masks, including the complete
CFA, CIE, personality, LSDA and type records. Linked addresses come from
#115. Private names, helper semantics, independent linking and whole-node
identity remain unproved.

## Reproduce

Use Rust 1.95.0 with the offline lockfile, optimization level 3, checked
overflow, ThinLTO and three executable codegen units. The previous
[witness](../RE-012-i3927-connection-admission/witness.py) selects inlining.
The compiler script lists the LLVM 23.1.5 options.

```sh
P=research/work-items/RE-012-i3927-connection-polls
python3 -B "$P/verify.py" --rebuild
python3 -B "$P/verify.py"
python3 -B tools/run_tests.py --only test_node_runtime_connection_polls_115.py
(cd "$P" && sha256sum -c MANIFEST.sha256)
```

## Evidence

Change types: non-ui

Proof of change: [Both windows](../../byte-windows/node-runtime-connection-polls.json)
add 6,076 bytes. [The inventory](../RE-012-node115-node-runtime-function-inventory/connection-polls.log)
now has 865 placed matches in 895 counted functions. The
[vtable scan](../RE-012-node115-node-runtime-vtable-closure/connection-polls.log)
leaves four methods without windows. Next compare the two supervised thread
methods at 0x5a34440 and 0x5a35f50.

Test results: Linux x86-64 on 9b9f00cfa07 with this change, refreshed through
8410192c0df. Rebuild, inventory reproduction, catalogue check and all
32 focused tests passed. The controls cross methods and change fixed code, references,
the TLS load, its offset, unwind data and a PHI predecessor. Repository
verification stopped at the existing EVM RPC handlers.rs packet digest
mismatch before the full test suite could start.

Runtime logs: [Offline commands, tool versions and results](offline.log).
The [call-target replay](../RE-012-node115-node-runtime-call-target-closure/connection-polls.log)
and [relocation audit](../RE-012-i3927-relocation-audit/connection-polls.log)
record the remaining helper and data gaps.
