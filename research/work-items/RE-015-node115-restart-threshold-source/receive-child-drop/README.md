# RE-012 #3927 · Receive child cleanup on completion and poll unwind

Node-runtime, Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source and reference base 6305b20e0650a44eda2d777db08aa9c0773c367d.
The counter-to-timer packet started at ready receive. This adds the
previously opaque child cleanup, including the contested atomic path.

## Reproduce

From repository root run
`bash research/work-items/RE-015-node115-restart-threshold-source/receive-child-drop/replay.sh`.
Use Python with assertions enabled. [offline.log](offline.log) records
versions, input hashes, complete disassemblies and comparison outputs.
Only the independently authored Rust fixture runs. No captured execution.
Standalone rustc uses std only, with no Cargo graph or linked node.

## Evidence

Image VAs. FDE 0x4d2e84 relative to .eh_frame at 0xca6ed8 covers
0x2ac0140..0x2ac01f5. Its signed augmentation at 0x1179d6d
points to 0x25bc0c. The cleanup-only LSDA row 7e 03 95 01 00
maps the indirect call at +126 to landing +149. Both 0x2aeff09 and
0x2af0570 call this function with r13, the child at parent +0x128.

* +0xa0 zero selects the initial capacity/pointer pair, state 3 selects
  retained storage +0x20 and other tags return. Zero capacities skip release.
* In state 3 only middle +0x98 equal to 3 examines inner +0x90. Inner
  zero releases +0x48 first. Inner 3 loads the task from +0x88 and
  atomically changes 204 to 132 on equality. Failure dispatches via
  task +0x10 then table +0x20. Unwind still releases retained storage.
* All three release edges use slot 0x64df4a0 relocated to 0x635de30
  with pointer, capacity and zero. The unwind tail calls 0x63f0a50.

## Implementation and comparison

`src/node115-restart-delay/comparison/receive.rs` models initialized
synthetic views. Buffer and task names, Rust ABI and AcqRel/Acquire are
interpretations. The locked instruction alone cannot identify Rust ordering.
The test harness records releases without dereferencing sentinel pointers.
The static oracle binds branch destinations, field offsets and CAS operands
to the captured body. Its manually translated branches cover six values
per tag, eight allocation masks, four task states and two fallback outcomes.
At both opt levels 0 and 3 all 13,824 rows agree, including panic cleanup.
Mutating expected and replacement separately breaks 32 and 16 rows.

## Results and limitations

One complete extent mismatch for controller review, target 181 bytes,
optimized object 188 bytes. First difference at byte 15 with reversed
state test order. No masks, aligned credit or gate. Object relocations
and both full body hashes are in the log. The fallback table's concrete
identity, release implementation, concurrent schedules and whole ELF
remain open. Next bind the parent's +0x11f flag transfer and LSDA to
this child on poll panic and normal ready.
