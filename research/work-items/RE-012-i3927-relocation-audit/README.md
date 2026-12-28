# RE-012 #3927 runtime relocation fields and switch tables

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis only. The snapshot uses main 729eb0f067 plus
[the exclusion collector](../RE-012-i3927-exclusion-collect/README.md).
[offline.log](offline.log) preserves the earlier 834-body comparison.

## Question and blocker

Which data referenced by the placed runtime bodies still lacks a comparison?
The old snapshot omitted newer polls. A fresh run on ec47146868 stopped in
`controls()` because it required an existing mismatch to test a changed byte.
All 853 same-size bodies were already equal after placement. The partial run
also reported missing operands in 13 bodies. The existing report counted
uncovered addresses without identifying them, so it could not locate the
switches for comparison.

The packet now mutates a clean body containing a branch, records missing
addresses and reads 273 more fields from the original compiler and linker
records. The four node-error-release bodies have 19 fields, the three
expecting-text bodies have one each, and two-await drop has eight. Cleanup,
accept, artifact startup, weighted peer-work drop and the step sampler supply
19, 98, 73, 23 and 30 respectively. Tests replay those records independently
of the saved snapshot. Five bodies have no rows and no missing-operand finding.

## Switch reconstruction

[tables.py](tables.py) reads the compiler case offsets in nine packets.
[tables.json](tables.json) records their hashes, function extents, operand
offsets, table addresses and individual case offsets.

| Function | Start | Tables | Cells |
| --- | --- | ---: | ---: |
| Peer verification | 0x2ae0920 | 3 | 13 |
| Reachability copies | 0x2ae6d70, 0x2cb2570 | 2 | 8 |
| Gossip RPC | 0x5a60a50 | 6 | 25 |
| Stream reader | 0x5a806f0 | 5 | 20 |
| Upload check | 0x50da0e0 | 1 | 6 |
| Consensus port accept | 0x2cc02d0 | 7 | 30 |
| Async cleanup | 0x2ca4090 | 1 | 4 |
| ClientBlocksError decode and Display | 0x2e464f0, 0x5aaa0c0 | 2 | 14 |
| NodeError Debug copies | 0x564a710, 0x5a8a880 | 2 | 44 |
| NodeError Display | 0x564ad60 | 1 | 22 |

The first 17 tables use compiler-side linked offsets. The last 13 use
object relocation records. Each signed little-endian cell is the function
start plus the compiler case offset minus the placed table address. The
checker requires a complete decode of one FDE, a RIP-relative LEA at the
recorded operand reaching the table, and a local instruction boundary for
every case. It compares the result directly with #115 without masking.
All 186 cells match, 744 bytes total. [tables.bin](tables.bin) holds the
reconstructed bytes in address order.

### Recovering the error formatters

The [previous search](../RE-012-node115-node-runtime-jump-tables/README.md)
found no qualifying body in the wire object. [errors.py](errors.py) instead
builds the two original RE-005 transport-runtime-logic Rust probes embedded in
their verification scripts. Rust 1.95.0, ThinLTO, 16 codegen units, optimization
level 3 and overflow checks reproduce each selected unplaced function SHA-256.
The object reader resolves the table relocations back to that function's text
section. [errors.json](errors.json) records the cases and compiler source
hashes. The two Debug copies share a compiler body and use different table
addresses. The separate Debug reference at 0x5a2d540 also matches all seven
cases but its table at 0x938ee8 already has a window. It adds no bytes here.

## Scope and limits

[verify.py](verify.py) compares first-party runtime bodies using the
[serialization audit](../RE-005-node115-serialization-relocation-audit/README.md)
ELF and unwind reader. All 872 same-size bodies agree after placement
(699,035 bytes). Of 17,290 fields, 16,084 have a type and 1,206 have only
an offset. All 4,334 recorded addresses agree. The 126 tracked global symbols
each resolve consistently. Placed operands may use #115 addresses. The audit
does not establish independent linking, private symbol identity or unwind
equivalence.

| Destinations from these 872 bodies | Distinct | Registered | Uncovered |
| --- | ---: | ---: | ---: |
| Functions including GOT references | 2,077 | 2,074 | 3 |
| .data.rel.ro | 520 | 517 | 3 |
| .rodata | 966 | 966 | 0 |
| .data | 17 | 17 | 0 |

The [exclusion collector](exclusion-collect.log) closes the reference at
0x5b2af21. Its rust-alloc registration leaves the 872 first-party bodies
unchanged. Three functions at 0x2ae1690, 0x55ea030 and 0x59ec200 remain.

The [peer IP builder](computed-ips.log) closes the call through 0x64e5bf0.
Its 16 PLT32, five GOTPCREL and one PC32 fields reach eight more function
addresses. Seven have comparisons. The 994-byte helper at 0x5347470
remained open at that snapshot.

The [RPC reply](rpc-reply.log) closes the call through 0x64ebfb0.
Its seven PLT32, ten GOTPCREL and two PC32 fields add three distinct
function destinations. All three have registrations.

The [map quorum check](map-quorum.log) closes the reference through
slot 0x64e7370 and adds ten PLT32, seven PC32 and six GOTPCREL fields.
All five additional function destinations have windows.

The [freeze writer](freeze-writer.log) adds 21 PLT32, 26 GOTPCREL
and 23 PC32 fields. All seven additional function destinations have
windows. Both direct-call decoders still agree on 8,673 sites.

The [request builder](request-builder.log) closes the reference through
slot 0x64e6c60. It adds four PLT32 and eight GOTPCREL fields. The three
newly reached functions already have windows.

The [history merges](history-merges.log) add 23 PLT32, 12 PC32 and
ten GOTPCREL fields. The two merge addresses now have windows.
All 12 additional function destinations already had registrations.

The [boxed gossip polls](connection-polls.log) add 44 PLT32, 92 GOTPCREL,
14 PC32 and two GOTTPOFF fields. All nine additional function addresses
have windows. The log label at 0x605663 already has a 24-byte data window.

[Both listener polls](listener-polls.log) add 29 PLT32, 74 GOTPCREL and 74 PC32
operands. Their [ten dispatch tables and two port lookups](../../data-windows/fp-node-runtime-bind-polls.json)
account for 196 bytes. Diagnostic locations and vtables remain address
bindings in that comparison.

The [CLI destructor](cli-drop.log) adds 17 PLT32, 14 GOTPCREL and 17
PC32 operands. One points to the [eleven-way switch](../../data-windows/fp-node-runtime-cli-drop.json).
Sixteen select halves of the existing constant at 0x457d20.

The [connection work pair](connection-work.log) adds 48 PLT32, 50
GOTPCREL and two PC32 operands. The [two switches](../../data-windows/fp-node-runtime-connection-work.json)
account for all 64 bytes reached at 0x60344c and 0x60349c.

The [suspended pair](suspended-startup.log) adds 62 PLT32 and 20
GOTPCREL operands. Both 1,042-byte placements agree with the target.
All 17 newly reached function addresses have windows.

The [startup cleanup](nested-startup.log) adds 53 typed operands and
two [dispatch tables](../../data-windows/fp-node-runtime-nested-startup.json).
Its complete placement closes the function reference at 0x2c85400.

The [outcome lock comparison](outcome-lock.log) adds 29 typed fields.
Both callers are outside the 855 bodies, so the function gap count here
is unchanged. NV admission accounts for 17 fields and two reads of the new limit
diagnostic at 0x93ba20. The three function gaps span 50,467 bytes. The [direct-call inventory](../RE-012-node115-node-runtime-call-target-closure/)
uses a different population. A registered address alone cannot prove the
identity of a callee or a whole data object. The [30 tables](../../data-windows/fp-node-runtime-switch-tables.json)
reduced uncovered addresses from 97 to 67. The [next comparison](../RE-012-i3927-runtime-read-only/offline.log)
covers 28 further addresses. Ten more are [formatter tables](../RE-012-i3927-debug-vtables/offline.log).
[Nine runtime objects](../RE-012-i3927-runtime-lazy-data/offline.log) account for another 12 addresses.
[Four formatter addresses](../RE-012-i3927-formatter-boundaries/offline.log) are now covered.
The [thread launch tables](../RE-012-i3927-thread-closure-tables/offline.log) cover three further addresses.
[Two delayed channels and the disable task](../RE-012-i3927-scheduled-task-tables/offline.log) cover three more.
[Four error tables](../RE-012-i3927-error-dispatch-tables/offline.log) account for five caller references.
[records.json](records.json) lists three remaining addresses, 0x6400200, 0x64a2048
and 0x64b7070. Their pointer slots alone cannot qualify as data windows.

All registered extents now agree. Another 29 counted functions lack a window. Identity remains open.

## Reproduce

Use Python 3, Capstone and pyelftools with the pinned ELF. To remeasure a
changed registry, run `verify.py --snapshot --list` in a scratch checkout.
The ordinary replay checks the saved snapshot.

```sh
P=research/work-items/RE-012-i3927-relocation-audit
python3 -B "$P/errors.py"  # Rebuild with the installed Rust 1.95.0 toolchain
python3 -B "$P/tables.py"
python3 -B "$P/verify.py" --list
python3 -B -m unittest -v tests.test_node_runtime_relocation_audit_115
(cd "$P" && sha256sum -c MANIFEST.sha256)
```

## Evidence

Change types: non-ui

Test results: Linux x86-64, Python 3.14.10, Capstone 5.0.7, 7ba10011dc with
this change. The field audit detects eight altered inputs. Table controls
reject a wrong but local case, an instruction interior and a shifted base.

Proof of change: [refresh.log](refresh.log) shows the original failure,
the recovered field report and the reduction from 58 to 28 uncovered
read-only data addresses after registering 30 switches.

Runtime logs: [Offline comparisons and corruption tests](refresh.log).
