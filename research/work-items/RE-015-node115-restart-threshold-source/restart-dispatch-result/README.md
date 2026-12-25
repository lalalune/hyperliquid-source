# RE-012 #3927 · Restart dispatch result and worker creation failure

Node-runtime on Linux x86-64 #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base a1c8816de88b97833bb7f50305ea428ca44ac5a4.

## Reproduce

From root with assertions enabled run
`bash research/work-items/RE-015-node115-restart-threshold-source/restart-dispatch-result/replay.sh`.
[Offline log](offline.log) records options through the hashed script, hashes,
toolchain, ELF VA disassembly and traces. Only local Rust fixtures execute.
No external Rust dependencies. Text file offset is VA minus 4096, rodata
offset equals VA.

## Evidence

The [constructor](../restart-spawn-owners/README.md) stopped at the call.
FDE 0x2b3c9d0..0x2b3ccb6 passes task R15 and flag 1 through slot
0x64e7718 at 0x2b3cb6a into FDE 0x5cf5100..0x5cf55d7. Closed flag +196
takes a 64-unit subtraction and virtual call +48 then clears EDX.
At 0x5cf5158 the return tag becomes 1. Even the slow unlock preserves
RDX through RBX. At 0x5cf5233 tag 0 leaves RDX unspecified.

After enqueue and a call to 0x5cf6e80, zero first result word selects
the failure switch at 0x5cf5407. The four signed table offsets at
0x94d870 select byte +16, byte +15, OS code in bits 32..63, or inline
kind capped at 42. Only OS code 11 or kind 13 with nonzero count at
+248 takes 0x5cf5467 to 0x5cf33b0 and tag 0. Worker count and error
types are inferred from update sites, drop glue and the diagnostic.

At 0x2b3cb70 only odd AL with nonzero RDX branches to 0x2b3cbd5.
Thus shutdown still releases the runtime reference and returns R15.
The error arm saves RDX at rsp+88 and supplies the formatter through
0x64df4b0 and literal at 0x431a60 to the call through 0x64df6b8.

## Implementation and comparison

Independent src/node115-restart-delay/comparison/dispatch.rs models
the failure decision and caller predicate. Ok transfers disposal to the
caller of the projection. Synthetic pointer fixture reads only. The
instruction-derived model uses Capstone operands and actual jump table
entries with manually traced branches. Each build matched 768 register
pairs and 144 error inputs including repeated pointer-kind aliases.
Output columns are kind address, disposal argument and diagnostic word
(zero means absent). Five changes to code operands or table order all
changed output. No native execution, byte masks or compiled identity claim.

## Limits

Existing foundation entries node115-thinlto-5cf5100 and
node115-foundation-shell-spawn-2b3c9d0 cover these functions. No new
registration or gate. Queue growth, scheduler, worker creation internals
and unwinding remain outside this comparison. Next establish which
cleanup runs for diagnostic failure versus suppressed error disposal.
