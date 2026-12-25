# RE-012 #11361 — Does eth_getLogs reject a long range before polling the permit?

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base and harness revision bf0aa906413e5f939677e90712503e713629347f.
Scope is the first poll of the evm-rpc query with a synthetic latest head.

## Issue assessment

The supplied lalalune #11361 remains valid in part. At this revision
src/hl-node/src/http_server.rs:923-947 reads balances and executed blocks,
but still substitutes a local digest for an unexecuted block. Lines 1057-1085
scan logs and describe a missing range budget. The supplied always-empty
description is stale. No hosting query or synchronized run was performed.

## Observations

RE-011-i3922-get-logs-limits/emulate.py supplied the answer at 0x2502740.
Its forced rejection reaches -32005 before any permit poll. The earlier
RE-001-node115-foundation-lock-scopes and
RE-012-i3924-evm-rpc-profiled-lock-closures already identify a zero return
and an empty timed critical section separately. This replay removes the
range hook, connects both bodies to the actual query and compares admission,
argument layout and lock transitions through the next poll or scan boundary.

All addresses are ELF VAs. offline.log records authenticated .eh_frame ranges,
Capstone calls and branch bytes. At 0x2a2d8ec RDI is the store pointer from
context +0x3e0 advanced by 16, RSI points to the 17 client bytes at future
+0x582, RDX points to the u64 unit count and RCX is 0x6445070. The wrapper
passes the first three words through a stack environment. At object +0x20
zero the scope takes 0x29b3138. The three clock calls in 0x2a35070 see the
mutex at object +0x2d0 transition 0,1,0. The sampled object is unchanged on
return. The scope's single decoded ret follows xor eax,eax. The wrapper
restores RSP and returns. The poll tests AL and takes 0x2a2d35e on zero.

## Inference and limits

For spans 10 through 1000 the count is floor(span/5) minus one. Treat it
as an argument, with no evidence of budget consumption or refusal on this
path. The separate filter permit still matters from span 5 onward.
src/evm-rpc/src/handlers.rs:1136 exposes a rejection switch useful for
fault injection. It should not establish a production budget requirement.
The other direct touch call at 0x29b38aa was inspected statically only.
Next check contention, profiling and actual permit scheduling.

The fixture uses empty filters, explicit start and latest at 1,000,000,
zero profiling flags (+0x20 and +0x2c8), no contention. The existing
MIT harness supplies lookup, head, allocation, copies, drops, panic traps,
permit replies and the scan stop. Added clock and elapsed hooks supply
synthetic times and scratch output. No synchronized values, log contents,
concurrency, JSON envelope, server integration or whole-node parity proven.
No masks, new identity windows, registry candidates or gate changes.
Only independently written Rust runs natively. Target instructions are
interpreted offline with tools/x86_115.py.

## Evidence

Change types: non-ui

Test results: make doctor passed. make verify stopped at the preexisting
tools/elf_index.py packet digest mismatch. Python 3.12.3, Capstone 5.0.7,
GNU objdump 2.42, rustc +1.95.0 (59807616e), edition 2021, default flags.
Replay checks the digest, FDE ends and calls, builds range.rs directly,
and compares all 1001 accepted spans with a pending permit plus 60 boundary
cases across two client patterns and three permit answers. All matched.
In-memory controls change xor eax,eax to mov al,1 and shift 18 to 17.
The first skips the permit and rejects, the second changes 2 units to 5.

Proof of change: offline.log includes both the old forced answer and the
observed outcomes. For span 15 with permit acquired the real path reaches
scan. Permit rejection alone still gives -32005 in the unchanged fixture.

Runtime logs: [offline.log](offline.log). Reproduce from repository root.

```sh
set -e
p=research/work-items/RE-012-node115-i11361-b
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/replay.py" >work/i11361-b.log
cmp "$p/offline.log" work/i11361-b.log
```
