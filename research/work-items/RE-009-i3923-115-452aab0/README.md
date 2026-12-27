# RE-009 · #3923 · Core ownership during block_in_place

Static ABCI checkpoint wrapper study, shared Tokio/Foundation machinery.
Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `3a2ab957b183a2955a8848616ff36a956d078d9c`. No ownership reassignment.

## Evidence

Which unwinds release the incoming core? The prior
[step 2 B](../RE-009-node115-i3923-step2-b/README.md) checks runtime and
worker reset. Here the separate queue cleanup is traced through its
trampoline, saved pointer, nested failure and resume edges. ELF VAs
[0x452aab0, 0x452aeb9) come from FDE 0x12aa918, PC-relative LSDA
0x33e6fc. The earlier selector calls are 0x5a080b9 and 0x5a08919.
[Raw comparison](comparison.log) includes the instructions and site tables.
Offsets below are hexadecimal from each body start. Names are inferred
from the previous Rust relocations and assertion bytes.

| Call role | #115 site → landing | Step 2 B placed | Rust projection |
|---|---|---|---|
| Overflow | 144 → 3c2 → 3da | 145 → 3c7 → 3df | 2b → 4f |
| Remote | 1e2 → 3da | 1e7 → 3df | 23 → 4f |
| Missing parker | 360 → 3da | 362 → 3df | 1b → 4f |
| Displaced core release | 204 → none | 20a → none | 3c → none |
| Spawn | 222 → none | 22a → none | 49 tail jump |
| Incoming core release during cleanup | 3e2 → 3e9 | 3e7 → 3ee | 55 → 63 |
| Resume | 3fe → none | 43a → none | 5e → none |

At 0x452ab65 the wrapper loads [r13+0x18], clears the pair at
[r13+0x10] and saves the non-null pointer at [rsp+0x10]. The three
pre-publication failures converge on 0x452ae8a. The overflow call ends
exactly at its exclusive LSDA bound, so replay uses return PC minus one.
The pad saves RAX in RBX, loads that spill into RDI and calls 0x4536b90.
Success jumps past both resets to 0x452aeab and resumes with RBX in RDI.
Failure has action 1 (filter −1, no successor, empty list), reaching the
call through 0x64df4c0 consistent with panic_in_cleanup.

On the normal path 0x452ac97 reloads the spill. A zero at +8 selects
the assertion at 0x7d3e30. Otherwise 0x452acab exchanges RDI with
[[r13+8]+0x20]. Only a non-null **old** RDI reaches 0x4536b90 here.
Neither this release nor spawn has a local landing pad. This supports
transfer at the exchange and rules out unconditional local drop through
spawn. The assertion is physically after the exchange but logically before it.

## Reproduce

From the repository root with rustc 1.95.0 (59807616e, LLVM 22.1.2)
and x86_64-unknown-linux-gnu std installed, Python 3.12.14, Capstone
5.0.7 and pyelftools 0.33. Tested on arm64 macOS. Only temporary
ET_REL objects are created. No linking, Cargo or binary execution.

```sh
p=research/work-items/RE-009-i3923-115-452aab0
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
python3 -IB "$p/replay.py" | diff -u "$p/comparison.log" -
```

## Implementation and comparison

[handoff.rs](handoff.rs) is an independent ownership projection. The
synthetic selector represents individual paths. Opaque C-unwind calls
stand for boundaries only. SeqCst is a modeling choice consistent with
xchg. Exact source ordering strength is unknown. Two optimized builds
agree on 105 text bytes, LSDA and relocation names/offsets. For unplaced
calls read relocation names, ignoring placeholder destinations printed
at the synthetic disassembly base. All seven rows above agree in local
cleanup role, including the tail jump distinction. Nine mutations fail.
An initial checker read the LEA destination instead of its memory operand
and stopped at the RIP check. Replay now reads the source operand.

Original [validation log](../RE-009-node115-i3923-step2-b/validation.log)
and [records](../RE-009-node115-i3923-step2-b/records.json) remain in
place. Replay pins the records and compiler.bin and uses the existing
conditional placement without rebuilding Tokio. The full wrapper remains
unmatched, 1,093 bytes against 1,033. No masks, aligned score, new window
or gate. The projection omits queue algorithms, TLS and worker setup,
helper bodies, ABI, data, vtables and link layout. Runtime behavior and
whole-ELF identity remain open. Next isolate the inlining decision for
the separate exceptional worker reset while preserving these cleanup edges.
