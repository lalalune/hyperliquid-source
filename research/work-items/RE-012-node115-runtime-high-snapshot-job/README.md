# RE-012 · Cleanup of a cross-worker snapshot read

Component `node-runtime`, issue #3927. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All locations below are linked VAs in `artifacts/node/115/hl-node`.
The base for this analysis is `fb902e17b6a05d0b0f6a9669987d044804705360`.
Only the node was inspected. The snapshot being read is intended for the supervisor.

## Evidence

Change types: non-ui

Proof of change: The [state reader packet](../RE-012-node115-visor-state-read/)
stopped at the cross-pool scheduling edge. Both calls at `0x4fc4dc7` and
`0x4fc4de0` enter `0x59e8b20`. Its callback operand at +0x54 resolves to
`0x5668dc0`. The dispatcher calls the injector at +0x61 and the callback
calls Rayon wake_specific_thread at +0x15d. In the dispatcher landing pad,
`0x59e8cc2` passes the stack job to the previously unmatched
`0x5a549a0..0x5a54a3b`. [records.json](records.json) pins the FDEs,
edges, code hashes, raw differences, source and target operands.

The job starts with tag 2. On success, the worker stores the two freeze
words first and finishes a 64-byte snapshot before signalling the latch.
At the cleanup entry the first word below 2 or its low 32 bits equal to 2
or 3 bypass destruction. Otherwise +8 is a data pointer and +16 a vtable.
A non-null drop slot is called at +44. The LSDA in both ELFs covers
[44,49) with cleanup at +102. On either return or unwind, vtable size
zero skips deallocation. For nonzero size, flags are log2(alignment)
when alignment exceeds size or 16 and zero otherwise. The landing pad
resumes unwinding after the conditional release.

Inference: [the Rust model](model/src/main.rs) expresses a stack job's
empty, success and boxed panic alternatives. Names are local. Neither
the dynamic panic type nor its vtable contents are established. The
reader's allocation to this runtime service follows the two direct calls.
The generic scheduling implementation can have other users.

Test results: Run at repository root on Linux x86-64 with Python 3.12,
pyelftools 0.33 and rustc 1.95.0. All Cargo dependencies are local paths.
The verifier reuses the ELF operand reader from the writer cleanup packet.

```sh
p=research/work-items/RE-012-node115-runtime-high-snapshot-job
python3 "$p/verify.py"
CARGO_HOME="$(mktemp -d)" CARGO_TARGET_DIR="$PWD/work/job-test" cargo +1.95.0 test --offline --locked --manifest-path "$p/model/Cargo.toml"
python3 -m unittest tests.test_node_runtime_high_snapshot_job_115
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Runtime logs: [offline.log](offline.log) records two clean release builds,
a control build and the layout test. The additional LLVM cold callsite
inline threshold of 100 reproduces the inline exceptional deallocation.
This is a small-model parameter. The original threshold is unknown.
The default build has a separate Box drop call and only 124 bytes.
Its complete hex is retained. No captured program ran.

[bodies.bin](bodies.bin) is the original linked Rust symbol. All 143
bytes outside three four-byte displacements match. Both GOTPCREL fields
must reach _rjem_sdallocx through RELATIVE entries (target `0x635de30`,
witness `node115-native-w3-tls-0320`). PLT32 must reach the
_Unwind_Resume jump slot. Both sides are checked. Every byte flip and
kind substitution is rejected. No identity gate change. The remaining
question is whether the entire 437-byte cross-worker dispatcher can
be reproduced with the same result layout.
