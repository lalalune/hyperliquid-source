# RE-012 #3927 delayed channels and the node disable task

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Offline evidence at main 16fed025d6 plus this change. The captured node
and the probe executables were never run.

## What do the three launch tables dispatch?

The [scheduled forwarders](../RE-012-node115-scheduled-forwarders/)
identified the two channel labels. The [disable launch](../RE-012-node115-node-disabler-launch/)
located the third table. The [new comparison](records.json) follows
the table relocation in each Rust object through its exact drop and
poll symbols. The worker build also resolves the calls from poll into
the other compilation unit.

| Task | Constructor and PC32 displacement fields | Table | Size | Drop | Poll |
| --- | --- | --- | ---: | --- | --- |
| node_stream_connection | 0x2e06ac0 +493 | 0x6451ab8 | 264 | 0x2de04b0 | 0x2e075f0 |
| client block or tx | 0x2e06e40 +493 | 0x6451ad8 | 280 | 0x2ddfd00 | 0x2e071c0 |
| node_disabler | 0x5a6cfb0 +349 and +489 | 0x64b8ac8 | 288 | 0x5a59220 | 0x5a6d200 |

Each LEA resolves to the indicated table. The object provides a complete
32-byte section with alignment word 8 and two absolute relocations at
+0 and +24. All 96 file bytes agree, including zero pointer storage.
All six loader offsets and RELATIVE addends agree separately. Placement
uses #115 addresses. The [data shard](../../data-windows/fp-node-runtime-scheduled-tasks.json)
adds only these three tables. Function coverage and ownership are unchanged.

## Two builds of the same channel source

[compile.py](compile.py) uses the [batch 3 probe](../RE-012-node115-agy-runtime-batch3/probe/)
with Rust 1.95.0, ThinLTO, two node codegen units and v0 mangling. The
builders configuration uses the original crate. For the workers build
a temporary copy removes the two callers of `delayed_extra` and their
references in main, then enables `hl/workers`. The script checks that
the [channel source](../RE-012-node115-agy-runtime-batch3/probe/node/src/channel.rs)
is identical. Compiler symbol disambiguators and anonymous section hashes
are omitted from names in [compiler.json](compiler.json). The stored
bodies, fields, addends and unwind records retain their emitted values.

The default configuration matches both 882-byte builders. Its poll bodies
are 696 and 712 bytes against 1,030 and 1,064. The workers configuration
matches both polls, but 49 bytes outside relocation fields differ in
each builder, including register assignments in the optional name path.
Both configurations match both drops. The default build shares drop
symbols named for `delayed_extra`, which the live relocation selects.
For the disable task one build matches all three bodies, 1,226 bytes.

| Poll | Call to send | Call to receive |
| --- | --- | --- |
| 0x2e075f0 | +370 to 0x2cee110 | +452 to 0x2cddeb0 |
| 0x2e071c0 | +391 to 0x2ced920 | +477 to 0x2ce0f40 |

The receive helpers are Tokio `PollFn::poll` instantiations. Both
544-byte bodies match outside validated fields. The [TLS comparison](../../../tools/byte_progress.py)
checks register-preserving GOTTPOFF relaxation at +20 and +403 with
thread offset −0x1130. Other code comparisons exclude only the recorded
four-byte displacements. Each accepted function agrees on FDE range,
CFA, CIE, personality, LSDA and types. The 294-byte send differs in
length from the 302-byte target. The other send differs in 176 fixed
bytes out of a 276-byte extent. Both also differ in unwind data. These
failures remain separate from the [prior send comparison](../RE-012-node115-channel-forwarder-workers/).
The builds do not establish a common link, complete service behavior,
private type identities or whole-node equivalence.

## Reproduce

Use the repository root with Python, Rust 1.95.0 and the vendored build inputs.
The rebuild compiles offline in temporary directories under work/.

```sh
P=research/work-items/RE-012-i3927-scheduled-task-tables
python3 -B "$P/verify.py"
python3 -B "$P/verify.py" --rebuild
python3 -B tools/run_tests.py --only test_node_runtime_scheduled_task_tables_115.py
(cd "$P" && sha256sum -c MANIFEST.sha256)
```

## Evidence

Change types: non-ui

Test results: The verifier rejects 96 single-byte mutations, six moved
pointers, six missing pointers and six wrong method targets.

Proof of change: [Records](records.json) retain the constructor operands,
loader addends, cross-unit calls and the failed code comparisons. Three
previously uncovered data destinations now have complete windows.

Runtime logs: [Compiler replay and offline coverage checks](offline.log).
