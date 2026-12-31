# RE-011 #3922 · Per-block log collector and three cleanup paths

Component `evm-rpc`. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `b60e533502b477f602f0e08ae4f29b38036f51e9`. Addresses below are ELF VAs.

**The collector remains unmatched.** The [Rust model](collector.rs) emits
1,541 bytes against the 1,526-byte FDE at 0x16bffa0..0x16c0596. Only
324 positions agree raw at the same offsets. It calls its predicate
and vector growth helper directly, while the node uses the GOT. Stack
slots, branch and copy order also differ. Both have eight exception
table entries, with different protected ranges. No placement,
registration or acceptance change.

This follows the [earlier scan](../RE-011-i3922-get-logs-scan/README.md)
past its normal exits. The [scan cancellation model](../RE-011-i3922-log-scan-drop/scan.rs)
has a successful stub at this boundary. The probe here implements
selection, budgeting, transaction lookup, log ownership and error
construction together. It uses the scan layouts and the existing
[range error shell](../RE-011-i3922-store-range/harness/evm_rpc/src/evm_store.rs).
The new tests run independent Rust. The target is read only as data.

## What survives a failed call?

[unwind.py](unwind.py) reads each cleanup destination from that
input's own LSDA. It starts at the landing pad with a synthetic
exception and live objects on the stack. It interprets instructions
through the log and error destructors and stops at resume or panic.
The compiler object uses its own symbolic call addresses in an
isolated interpreter mapping. No target displacement is inserted.

| Throwing operation in #115 | Pad | Live state in #115 | Live state in probe |
| --- | --- | --- | --- |
| Bytes clone at 0x16c02a3 | 0x16c0558 | Topic capacity and pointer at rsp+8 | rsp+0x10 |
| Result growth at 0x16c03c1 | 0x16c0540 | Whole pending row at rsp+0x128 | rsp+0x150 |
| Box allocation error at 0x16c052a | 0x16c0581 | Error at rsp+0x68 | rsp+0x118 |
| Row drop at 0x16c054b during unwind | 0x16c0552 | Double unwind | Double unwind |

The comparison covers 41 synthetic cases. Before the data clone returns,
the collector can release only the topic allocation, at 32 bytes per
element. During vector growth it calls 0x16b9a80, which also dispatches
the Bytes drop at vtable +32. The box failure calls 0x16ba050, which
distinguishes owned and borrowed text, absent data and empty buffers.
The checks compare the release pointer, size and flags, Bytes owner,
order and saved exception. Exchanging the first two pads is rejected.
These are conditional transitions. They do not show that an actual
allocator failure unwinds rather than aborting.

## Seven direct comparisons from one build

The poll at 0x2a2cb70 calls the collector at 0x2a2e341. Starting at
the compiled collector, [audit.py](audit.py) follows the relocation
symbols in call order. No function is selected by similarity. It pairs
them with the destinations of the indicated node calls and checks
full extents, fixed bytes and CIE, CFA and exception information.

| #115 call | Destination | Role | Bytes |
| --- | --- | --- | ---: |
| 0x16c0152 | 0x1450ad0 | Address and topic predicate | 299 |
| 0x16c01e4 | 0x1756f50 | Transaction hash accessor | 235 |
| 0x16c03c1 | 0x16e0b00 | Grow result vector with 216-byte rows | 100 |
| 0x16c0497 | 0x17024e0 | Oversized-response constructor | 416 |
| 0x16c050a | 0x172dfc0 | Lazy header initialization | 71 |
| 0x16c054b | 0x16b9a80 | Pending row drop | 58 |
| 0x16c0589 | 0x16ba050 | Error drop | 74 |

The [records](helpers.tsv) include eight more definitions reached
through those links. Five are 73-byte transaction cache initializers.
The grow helper calls the 233-byte function at 0x16e0be0. Slots 24
and 32 in the header vtable point to 0x1725ff0 and 0x172e010. Both
target methods call 0x1426dc0. This model uses a separate [fixture
boundary](header.rs) supplying an existing hash. The comparison
checks the two callbacks but leaves the computation of the hash open.

Across the 15 functions, 1,813 of 1,978 bytes agree raw. All 1,786
bytes outside 48 four-byte compiler fields agree. Every recorded
object field is zero. The audit checks all five transaction switch
entries and all four error switch entries, cache Locations, the
one-megabyte limit and both response strings. The [previous constructor](../RE-011-i3922-log-size-error/README.md)
used jsonrpsee-types. The small constructor here uses serde_json's
RawValue directly. It reaches the same outer body even though its
inner JSON conversion and result drop have different extents.
Those functions, hash-set internals, full error vtable and final
link remain open. The recovered layouts and names are inferences.

## Behavior and controls

[trace_collector.py](trace_collector.py) replays 34 pinned scans and
checks the existing observations before passing 100 reached calls to
[cases.rs](cases.rs). It captures the budget and output length on
entry and the new rows and status on return. The tests compare all
95 new rows, including indices of unmatched predecessors, the four
size failures, 89 hash accessor calls and the budget after each call.
Two failures occur after a row was appended. A receipt without a
transaction can still produce a row with no transaction hash. The
local node's stored-block count checks are unchanged.

The same scan boundaries still supply synthetic blocks, precomputed
transaction hashes, allocator and clock results, and the Bytes vtable.
The comparison observes lengths of log data. It does not establish
the contents of arbitrary payloads. The independent Rust test also
checks that a surviving row has separate topic storage and shares
its data buffer. A separate test exercises the lazy caches.

## Reproduce

Linux x86-64, Rust 1.95.0, Python 3.12, Capstone 5 and the C toolchain
for jemalloc. Start at repository root with the pinned image installed.
The locked builds use local paths from the hl-node manifest, release
optimization, overflow checks, 16 units and ThinLTO. Only the generated
tests run, in the isolated namespace. The five controls recompile
separate copies of the model and require an assertion failure in
the per-call replay. [Selected output](offline.log) records the
working comparison and the earlier limitations.

```sh
p=research/work-items/RE-011-i3922-log-collector-115
d=$(mktemp -d)
export CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=3
unshare -Urn python3 -B "$p/verify.py" "$d/output" --controls
```

Next compare the collector's block-bound tests and the order in which
the two hash copies and output fields are materialized.
