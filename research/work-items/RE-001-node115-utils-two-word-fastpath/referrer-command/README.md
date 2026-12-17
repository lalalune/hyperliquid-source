# RE-001 #3929 — command 12 from both executor tables to referrer export

Node-runtime, storage and info-api. Linux x86-64 #115 only,
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base c25ade00984d3201fa111ef73e4636ed82f85198. MIT analysis.

## Evidence

Change types: non-ui

Proof of change: [RE-009](../../RE-009-node115-cli-state-snapshot-source/)
connected the state reader to L4 collection for tag 13. The
[selector analysis](../../RE-001-node115-snapshot-selection/) left
the special route's concrete input open. Both tag 12 callers reach it.
Use Command::ComputeReferrerStates in src/node-runtime/src/cli.rs and
FileSnapshotKind::ReferrerStates in src/info-api/src/request.rs as
source leads. CLI word 12 and API variant 0 are distinct encodings.

| ELF VA or offset | First poll | Second poll |
|---|---|---|
| Command table | 0x60411c | 0x60bfc0 |
| Entry 10, after subtracting two | 0x2ae5c15 | 0x2cdfcd9 |
| Parent, selector stack offset | RBX, 208 | R13, 400 |
| Load through 0x64e73d0 | 0x2ae5c55 | 0x2cdfd17 |
| Call snapshot wrapper | 0x2ae5c7a | 0x2cdfd3f |
| State release destination | 0x2a9ff60 | 0x2c86fc0 |

## Implementation and comparison

Follow initial fallthrough from 0x2ae4233 and 0x2cde4d4 under SysV
callee saves. R14 already holds 2^63+1 at first dispatch. The second
increments R15 from 2^63 after the reader returns. The adjacent tag
13 is a negative control with different destinations. The check tracks
both input and output symbols from parent triples +200 and +224.
The input slice +208/+216 goes to 0x564a680. On even AL from
0x422e410 its RDX becomes RAX, then RSI. Output +232/+240 goes
to RDX/RCX. R8D is zero. Equality at 0x273bbad bypasses all three
L4 flag loads. Neither caller needs initialized L4 flags here.

The wrapper supplies 0x231ef30 with destination rsp+80 and source
rsp+16 containing state[0x970..0x980] followed by a pointer to
the saved state pointer at rsp+8. At 0x273bbe8, 0x2daff70 consumes
rsp+80 and produces a collection at rsp+16. The wrapper reuses
rsp+8 to point at this collection. Writer 0x26a4970 receives
&collection_pointer, output pointer, length, and the relocated
info_server/src/save_l4_snapshots.rs:51:45 location. Its filename
alone cannot distinguish these commands. A nonzero result calls
slot zero through the returned object's first word. Both normal
continuations then select collection cleanup by the high-bit sentinel.
No writer status is tested by either outer caller before state release.
Error destruction is inferred from usage. No claim of durable output.

## Reproduce

Test results: Linux, Python 3.12.3, Capstone 5.0.7, readelf 2.42,
Rust 1.95.0. From repository root

~~~sh
q=research/work-items/RE-001-node115-utils-two-word-fastpath/referrer-command
python3 -B "$q/check.py" >work/ref.log && cmp work/ref.log "$q/offline.log"
cargo +1.95.0 test --offline --locked --manifest-path src/node-runtime/Cargo.toml --test runtime_integration state_export_commands_
(cd "$q" && sha256sum -c MANIFEST.sha256)
~~~

Runtime logs: [offline.log](offline.log) and [cli.log](cli.log).
Two static caller slices, 20/20 single-byte corruptions rejected,
two existing Rust parser tests passed. Text file offsets subtract
4096, rodata identity, relro subtracts 8192. FDE hashes cover full
ranges, instruction comparisons only selected paths. No masks.

## Results and limitations

Assumes valid selected commands and ordinary returns. Parser tests
check argument order and required fields only. No captured execution,
new Rust body, registration or gate. Unknown producer internals,
unwind paths and serialization. Next resolve the collection's key
width, duplicate policy and representation switch in 0x2daff70.
