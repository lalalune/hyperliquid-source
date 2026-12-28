# RE-012 #3927 · Boxed gossip listener admission

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Can one Rust listener produce the table, cancellation code and dispatch
flag seen at each of the two gossip admission sites? The [earlier drop
comparison](../RE-001-node115-outer-connection-drops/) used a stand-in
registration and wait object. This probe uses the Tokio listener and
[port accept loop](../RE-012-i3912-node-port-accept/harness/) together.

## Observations

All addresses are unrebased ELF virtual addresses. Each producer copies
0x340 bytes and loads a table into r8 before calling 0x15d6730. Each
32-byte compiler section has words (0, 832, 8, 0) and two absolute
symbol references. The linked RELATIVE addends at +0 and +24 match
the following FDE starts. The flag is the low byte of the word stored at
stack +0x34ec by poll +0x833. The high byte initializes the child state.

| Producer and LEA offset | Table | Drop | Poll | Flag |
| --- | --- | --- | --- | ---: |
| 0x2ad5280 +0x22d | 0x64478b8 | 0x2a9fca0 | 0x2ad6560 | 1 |
| 0x2ad5600 +0x228 | 0x64478d8 | 0x2a9e0f0 | 0x2ad5980 | 0 |

The [dispatch trace](../RE-012-i3927-gossip-dispatch/) checks the two
scheduler paths for each flag. The [compiler output](compiler.json)
retains the constructor, complete sections, methods, field names and
method unwind records before and after the inlining experiment. The
constructor only witnesses the coercion. It omits the enclosing producer.

Both generated destructors grow from 457 to 570 bytes. All 426 bytes
outside the 36 four-byte displacements agree in each body. Applying the
independently recorded drop destinations reproduces the remaining 144
bytes. The unwind comparison includes the CFA program and LSDA.
These drops were already registered.

## Poll differences and assumptions

Both polls grow from 2,388 to 3,052 bytes. The node has 3,038 bytes per
poll. The [operand comparison](records.json) pairs 74 references in
instruction order in each case, checking opcode, operand form and repeated
symbol destinations. It checks the separate Tokio TLS relaxation at
+0x83d and records the extra target call at +0xa8b through 0x64df4c0.
The references are candidate bindings only. Register allocation, branch
displacements, cleanup paths and unwind records still differ. Neither
poll earns a function window.

The probe uses opaque payloads for the channel tails, writer, peer state,
counter and child work. The two type labels distinguish peer destructors
and flags. Their numbers have no protocol meaning. The child models
0x2ff8 bytes of task storage. The writer call can unwind while the lock is
held. The next comparison should isolate the extra cleanup landing pad
and the spills at poll +0xc6 before changing the scheduler code.

## Reproduce

Run from the root with cached dependencies. The rebuild uses Rust 1.95.0,
ThinLTO, opt-level 3, checked overflow and three codegen units for the
executable. [witness.py](witness.py) keeps the accept lockfile and adds
two direct edges to its existing parking_lot 0.12.3 package. It reads
pre-optimization bitcode to select the spawn and spawn cleanup wrappers
for inlining and keep PollEvented destruction and scheduler entry points
out of line. These choices are experimental. Neither executable is run.

```sh
P=research/work-items/RE-012-i3927-connection-admission
python3 -B "$P/verify.py"
python3 -B "$P/verify.py" --rebuild
python3 -B research/work-items/RE-012-node115-node-runtime-vtable-closure/tables.py
python3 -B tools/run_tests.py --only test_node_runtime_connection_admission_115.py test_node_runtime_gossip_dispatch_115.py test_node_runtime_vtable_closure_115.py
(cd "$P" && sha256sum -c MANIFEST.sha256)
```

## Evidence

Change types: non-ui

Test results: Linux x86-64 on d406fe0a6c9 with this change. All 15 focused
tests passed. Repository verification stopped on the pre-existing EVM RPC
packet digest mismatch. The full test run timed out at file 25 of 9,558.
Reproduction and catalogue checks passed.
The verifier rejects a bit flip at each byte and four cases
each of missing, shifted and substituted pointers. Tests also cross the
listener methods and damage a drop, a displacement addend and the layout.

Proof of change: [64 compiler bytes](tables.bin) raise exact registered
runtime table coverage from 117 to 119 of 125 and 4,128 to 4,192 of
4,384 bytes. The six open methods and component acceptance gates remain open.

Runtime logs: [Offline rebuild, measurements and tests](offline.log).
