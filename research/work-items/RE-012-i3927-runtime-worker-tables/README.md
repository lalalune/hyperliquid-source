# RE-012 #3927 · Runtime worker tables

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Which Rust futures account for the six remaining table data gaps in the
[runtime inventory](../RE-012-node115-node-runtime-vtable-closure/)? This
packet compares the data, method bodies and unwind records separately.

## Producer evidence

These addresses are ELF virtual addresses. Offsets identify the table
loads in each producer. The allocation immediately preceding each launch
agrees with the type size in the table. All six tables have alignment 8.

| Task | Producer and LEA offsets | Table | Allocation | Drop | Poll |
| --- | --- | --- | ---: | --- | --- |
| Info server | 0x2a911a0 +0x42, +0xb0 | 0x6447230 | 640 | 0x2a98d90 | 0x2ae1360 |
| Gossip RPC request handler | 0x5a62220 +0x41a, +0x56d | 0x64b8500 | 2,640 | 0x5a5c3f0 | 0x5a5e290 |
| Gossip RPC status | 0x5a62220 +0x36e, +0x587 | 0x64b8580 | 208 | 0x5a56fa0 | 0x5a61e40 |
| Delayed channel | 0x5a7c7d0 +0x48c | 0x64b8c40 | 264 | 0x5a3ede0 | 0x5a71040 |
| NV stream execution state | 0x5a81ed0 +0xc6 | 0x64b9188 | 96 | 0x5a5c580 | 0x5a820d0 |
| NV stream client blocks | 0x5a81ed0 +0x145 | 0x64b91a8 | 11,648 | 0x5a5c610 | 0x5a82670 |

The server also takes its table address at 0x2aeaef0 +0x3311. The first
three tasks pass the table in r8 to 0x15d6730 and load it again into rsi
for cleanup at 0x15dacd0. The other three pass it in rcx through the slot
at 0x64e1758 to 0x15d6ef0. The verifier reads the two gossip task names
and the two optional NV stream names from .rodata and checks their uses.

## Layout controls

The [connection](../RE-002-node115-connection-task-glue/) and
[peer-following](../RE-002-node115-follow-task-glue/) destructor probes
originally produced futures of 2,600 and 4,696 bytes when boxed. Both
short variants give the **same destructor instruction bytes** as their
full-size counterparts. A matching destructor alone misses these errors.

The request handler drops its awaited work from +0x890. The poll reads
and writes a byte at +0xa48, outside the smaller model. The client-block
task drops work at +0x1b8. Its nested state byte at +0x6b corresponds to
poll +0x223 in the outer object. Two qword stores at +0x2d70 and +0x2d78
reach the end of the 0x2d80 allocation. [The checks](records.json)
record these instructions and the smaller compiler sizes.

The experiment assigns opaque storage to the awaiting state using the
observed range. This is an inference about overlapping future storage.
The precise nested types and which locals occupy the tail remain unknown.
The two smaller builds are retained in [compiler.json](compiler.json).

## Comparisons and limits

The [build](compile.py) reuses the [status](../RE-012-node115-child-peers-status/),
[channel](../RE-012-node115-channel-forwarder-inlined/) and
[peer-view](../RE-012-i3927-node-runtime-dec24-wave39/) probes. It adds
a Future coercion to temporary copies of the two drop probes and the
[server probe](../RE-012-node115-info-server-serve-poll/). The pinned
server lock comes from [error dispatch](../RE-012-i3927-error-dispatch-tables/).
No executable is run. The compiler producers witness the coercions.
They need not implement the full enclosing node functions.

Each compiler PC32 reference reaches the start of a 32-byte section with
absolute relocations at 0 and 24. The [192 extracted bytes](tables.bin)
agree without masking. Each pair of loader addends is checked separately.
For equal-length code, the verifier masks the recorded compiler fields,
checks the named TLS relaxation where present and compares unwind data.

Eight of the twelve methods agree after relocation masking and have
equal unwind records. The other four comparisons retain these differences.

| Method | Probe / node bytes | Difference |
| --- | ---: | --- |
| 0x5a3ede0 | 355 / 350 | Forwarder drop extent and LSDA |
| 0x5a71040 | 1,770 / 1,770 | Equal instructions after masking, different exception call-site table |
| 0x5a5e290 | 1,275 / 10,163 | Request handler poll, opaque work |
| 0x5a82670 | 4,514 / 28,357 | Client block poll, opaque work |

The [separate drop model](../RE-008-node115-alt-future-drops-2a9e0f0/)
already covers 0x5a3ede0. The next comparison should isolate the
forwarder's cleanup paths and track the live values at +0x2d60 through
+0x2d78 in the client-block task. No new function window is claimed here.

## Reproduce

Run from the root with Rust 1.95.0 and cached crates. The builds use
release ThinLTO with overflow checks and save compiler objects. The server
uses 16 codegen units, the request handler uses three and the follow
driver uses one with two for its task library. The other probes retain
their packet profiles. Instance suffixes and anonymous symbol hashes
are normalized in labels. [compile.py](compile.py) records the flags.

```sh
P=research/work-items/RE-012-i3927-runtime-worker-tables
python3 -B "$P/verify.py" --rebuild
python3 -B "$P/verify.py"
python3 -B research/work-items/RE-012-node115-node-runtime-vtable-closure/tables.py
python3 -B tools/run_tests.py --only test_node_runtime_worker_tables_115.py test_node_runtime_connection_admission_115.py test_node_runtime_vtable_closure_115.py test_node_runtime_scheduled_task_tables_115.py test_node_runtime_gossip_dispatch_115.py
(cd "$P" && sha256sum -c MANIFEST.sha256)
```

## Evidence

Change types: non-ui

Test results: Linux x86-64 on dd905af0622 with these changes. All 23
focused tests pass. The negative controls reject swapped tasks, short
allocations, shifted slots, 192 single-bit mutations and 36 missing,
moved or substituted pointers. The first crossed-poll test found that
TLS decoding preceded the extent check. The verifier now rejects a
wrong length before reading the fields.
The clean rebuild and catalogue checks passed on c8530e9c5ab. Repository
verification stopped on the pre-existing EVM RPC handler digest mismatch.
The full suite timed out in the ABCI tests after 180 seconds.

Proof of change: [Table comparisons](records.json) raise registered
runtime table coverage from 119 to 125 of 125 and 4,192 to 4,384 bytes.
This covers the listed Rust trait tables. Tokio task tables, six methods
without windows and full runtime identity remain separate questions.

Runtime logs: [Offline comparison, tests and repository checks](offline.log).
