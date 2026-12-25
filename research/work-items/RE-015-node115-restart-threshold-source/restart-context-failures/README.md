# RE-012 #3927 · Runtime selection and restart spawn diagnostics

Component node-runtime. Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 4c3ae37133399e85c3e5b16b2be7de7a73edf786.

## Reproduce

From the repository root with Python assertions enabled run
`bash research/work-items/RE-015-node115-restart-threshold-source/restart-context-failures/replay.sh`.
[Offline log](offline.log) includes compiler, options via the hashed script,
input and build hashes, disassembly, relocations, traces and controls.
Only the standalone comparison Rust executable runs. No Cargo dependencies.

## Evidence

The [constructor](../restart-spawn-owners/README.md) assumed a runtime.
At ELF VA 0x2b3c9f1 the indirect call resolves via 0x64e0848 to
0x5cf2b50..0x5cf2c34. The byte at FS base minus 0x1130 plus 72 selects
the path. State 1 continues, state 2 reports error 1 before borrowing,
otherwise the function passes the TLS address and 0x5cdf410 through
0x64e0510 and sets state 1. Registration is inferred.

At 0x5cf2bcf the unsigned borrow count must be below signed maximum.
The increment precedes the handle test. Tag 2 restores the previous
count at 0x5cf2c27 and sets error 0. Both errors feed the byte at rsp+7
and formatter through 0x64e16c8 to the call at 0x5cf2b9c. The original
location argument is forwarded. For valid populated tags the handle
count is incremented and a negative old count traps. Ordinary return
decrements the borrow count. Tag 0 selects owner +528 and dispatch +568,
tag 1 selects owner +544 and dispatch +504 in the returned allocation.
No runtime flavor names assumed.

## Implementation and comparison

Independent src/node115-restart-delay/comparison/context.rs projects
the outcome and reproduces the diagnostic interface. The 36 trace rows
cross three states, four borrow counts and three tags. Expected values
use decoded immediates and the observed control flow. First-use registration
is assumed successful. Caller TLS access and atomics are not executed.

Object-only `rustc --edition 2024 -O --crate-type lib --emit=obj` on the
initial formatter left write_str external (50 bytes, excluded). Two linked
ThinLTO builds of the final comparison agree. FDE offset 0x33fdd0 in
.eh_frame at VA 0xca6ed8 bounds the complete Display body at
0x5cf3050..0x5cf3087. Raw equality 47/55, zero differences outside
R_X86_64_PC32 fields [19,23) and [44,48). Both linked source destinations
agree with retained relocation addends. The corresponding target references
resolve to 0x94d786 and 0x94d81b. All 59 and 83 bytes respectively agree
with both compiled data and emitted messages. Five mutations rejected
across opcode, both displacements and both messages.

## Limits

The catalogue already attributes node115-thinlto-5cf3050 to foundation.
No new registration or gate. Exact Tokio revision, dynamic writer slot
+24, panic handling, TLS destructor, scheduler and whole-body comparison
of the accessor remain open. Next trace dispatch at 0x5cf5100 to its
return tag and the error branch at 0x2b3cb7b.
