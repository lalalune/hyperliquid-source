# RE-005 #3917 Bridge message cleanup handler placement

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base e1bff04b7ee431dcee069154f4fb01e38989e066. ELF virtual addresses.

## Reproduce

At repository root use Python assertions, Capstone and Rust 1.95.0
with the default linker. No target execution. The recorded replay used
BUILDS=work/bridge-eh.IJ0ZrX from two fresh offline locked Cargo builds
of the MIT RE-009 fold harness. Leave BUILDS unset to rebuild both
including saved ThinLTO objects. See run.sh and the log for flags,
tool versions and input hashes.

~~~sh
d=research/work-items/RE-005-node115-bridge-request-abi-layout/invalidation-handler-placement
bash "$d/run.sh" >work/handler-replay.log
cmp "$d/offline.log" work/handler-replay.log
sha256sum -c "$d/MANIFEST.sha256"
~~~

## Evidence

Change types: non-ui
Test results: Two builds agree. Wrong bindings for all 15 code fields, mutations in all 37 dispatch entries and a shifted table base fail comparison.
Proof of change: Earlier CIE evidence excluded 52 bytes of the shared handler. The callback packet resolved two of its 13 fields. Here all 13 are placed from object records and independent destination searches, with no masks.
Runtime logs: [Object and target bytes, FDEs, calls, placements and controls](offline.log).

The invalidation caller at 0x3da7c40 and fold at 0x3d3a240 reach
the handler via CIE 0x103d604 and slot 0x64efa28. Replay that chain.
Five unwind imports use symbol-specific GLOB_DAT slots. The text
and data base providers identified by the preceding packet converge
at 0x5cad896 via a jump and fallthrough. The instruction ff5028
selects +40, reaching 0x5c81930 or 0x5c81940. Checking the instruction
matters because +32 contains the same pointer.

Find the four dispatch groups from PC32 addends and solve the first
entry against aligned .rodata positions. Only 0x948cc0 satisfies it.
Place every row using the object section symbol and its own addend.
Each signed offset relative to its group lands on an instruction
boundary within the handler. The five-word return table and panic
message each occur once in .rodata. The two core callees have unique
FDE matches outside relocation fields and unique GOT RELATIVE slots.

## Implementation and limits

| ELF VA | Rust dependency | Raw equal | Placed equal |
| --- | --- | --- | --- |
| 0x5cad7b0 | std rust_eh_personality | 1395/1439 | 1439/1439 |
| 0x1680e23 | core panic_cannot_unwind | 12/20 | 20/20 |
| 0x948cc0 | dispatch rows | 0/148 | 148/148 |
| 0x94a8c8 | return values | 20/20 | 20/20 |

Controller review only for shared dependency placement and dispatch data.
Deduplicate against existing std/core and data coverage. No first-party
credit or gate change. External unwind implementations, runtime branch
reachability, linked image layout and complete bridge identity remain
open. The second core callee at 0x1680c90 is attribution only. Next
check its location record and panic_nounwind_fmt call independently.
