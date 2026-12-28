# RE-012 #3927 · Synchronous gossip reply at 0x5a5dbc0

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`,
read as data from `artifacts/node/115/hl-node`. Can the earlier
[reply model](../RE-012-i3927-rpc-reply/model.rs) reproduce the complete
handler, including slow locks and cleanup, between decode and encode?

## Observations

The [request task](../RE-009-i3910-storage-dec25-gossip-rpc/) at
0x5a60a50 calls through 0x64ebfb0 at 0x5a61539. The slot selects the
1,729-byte FDE [0x5a5dbc0, 0x5a5e281). This accounts for the 500-byte
decision stand-in in the [caller comparison](../RE-012-i3927-gossip-reader-callees/direct.tsv)
as a separate runtime window. That comparison still measures the stub
in its own link. Ownership is inferred from the runtime caller, the
peer and cache accesses and the [dispatch trace](../RE-012-node115-gossip-rpc-dispatch/).

Offsets below are hexadecimal from entry. At +0x29 the peer arm calls
0x4fac310. The block arm at +0x4e checks membership at 0x4fac7e0 before
testing the local address and range. At +0x67 it saves the requested
end before subtracting the start. The rejection at +0x117 tests the
difference against 99. The counter path calls the clock at +0x14f,
prepares the reset event from 0x938671 and 0x453530 and calls 0x5617370
then 0x59db3a0. The cache guard covers the selected parent round and
the last key. The lower-bound failure at +0x59c takes precedence over
the upper-bound failure at +0x5a6. The successful path passes the
inclusive bounds to 0x4dce320 at +0x5e7 and the seven iterator words
to 0x5acca00 at +0x624. The cache and counter have distinct cleanup
entries at +0x679 and +0x694. Both can reach +0x6bb on a second failure.

## Build and comparison

[compiler.py](compiler.py) stages the existing locked Cargo graph with
Rust 1.95.0, requests object and LLVM IR together, and uses LLVM 23.1.5
for the two scheduled objects. It does not read the captured binary.
[records.json](records.json) preserves the three compiler extracts,
their relocations and both sides of each unwind comparison.

| Build | Bytes | Raw equal over common length | Unequal after placement | Normalized unwind |
| --- | ---: | ---: | ---: | --- |
| Plain Rust | 1,738 | 317 | different extent | different |
| Scheduled IR | 1,729 | 1,644 | 21 | equal |
| Final move order | 1,729 | 1,665 | 0 | equal |

The plain result reproduces the [previous negative](../RE-012-i3927-rpc-reply/records.json)
in body bytes, target bindings and unwind. Emitting IR alongside the
object changes the compiler-local label for the reset string. Its bytes
and resolved address are checked independently.

The IR schedule extends the time temporary's lifetime, moves independent
clock loads and pointer arithmetic, and shares stack space after copying
the initialized iterator. It keeps the last-key load under the cache lock
with a volatile load. The timeout arm selects a certificate pointer before
loading its round. The two range errors have explicit edges. Three empty
tied operands and three branch weights guide allocation and placement.
The choices describe this build only. They do not establish volatile Rust
accesses, measured branch frequencies or upstream compiler settings.

LLVM MC assembles the same instructions twice. The second order saves
R15 to the stack before setting R14D at +0x67. At +0x660 it prepares RDI
and EDX before copying RSI to R14. Neither group changes flags, crosses a
branch or moves a relocation. The verifier checks the instruction sizes,
the exact permutation and the unchanged unwind and reference tables.
The 21 differing byte positions from the first order are retained.

[verify.py](verify.py) checks the target FDE and caller and decodes all
410 instructions. All 1,653 bytes outside 19 compiler fields agree in
the last build. Only four-byte zero fields receive S − 4 − P. The seven
PLT32, ten GOTPCREL and two PC32 destinations must occur at the decoded
positions in order. Normalization covers the range, CFA, CIE, personality,
LSDA and types. The eight call-site rows are also compared. The #115
addresses are supplied for placement. Independent linking, helper
implementations, live contention and full node identity remain open.

## Evidence

Change types: non-ui

Proof of change: [Placed function](placed.bin), [controls](../../../tests/test_node_runtime_rpc_reply_placement_115.py)
and the original [case traces](../RE-012-i3927-rpc-reply/cases.jsonl).
Both schedules are also placed at 0x8000000 for paired interpretation.
The interpreter checks active reply fields, epoch, lock order and calls
with synthetic clocks, contention and external helpers. Normal inputs
visit 388 instructions. Injected failures visit the other 22.

Test results: Each schedule reproduced 928 returns and 30 failure traces
including ten double failures. Controls change all 19 addends individually,
exchange two destinations, move a cleanup site and alter five opcodes.
The repository check stops at the pre-existing EVM handler digest mismatch.

Runtime logs: [Offline checks](offline.log) include command output and
tested commits. Neither captured code nor the Rust objects were run.

```sh
python3 -B research/work-items/RE-012-i3927-rpc-reply-placement/verify.py
python3 -B tools/run_tests.py --only test_node_runtime_rpc_reply_placement_115.py test_node_runtime_rpc_reply_115.py
```
