# RE-012 #3927 — What survives a second child peer report?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component `node-runtime`, base `89ec15dde8b9e867aac4ebca3370983408689b74`.
The [parent packet](../README.md) injected the previous descriptor before
each ready poll. Here one synthetic task resumes ten times without
reinjection. The inputs are ordered child snapshots supplied to the
reporter. This path provides no evidence for accepting remote RPC traffic.

## Evidence

Change types: non-ui

Proof of change: The hourly task already filtered typed snapshots. The
standalone `peer_report.rs` encoder lacked that decision for ordered raw
rows. Its new opt-in cache shares the comparison and commit with
`gossip_rpc/child.rs`. The original stateless API remains available.
Repeated addresses still fail the encoder's input check before publication.
That check is a local boundary for map inputs.

[Trace](trace.log) records original bytes at linked ELF VAs, then events,
synthetic cache pointer, released row allocations and output. The parent
verifier binds the poll to `node/src/gossip_rpc.rs:62:54`. The call at
`0x5a61f23` reaches the length check at `0x4e06b40`. Equal lengths reach
`0x4e56dc0` via `0x4e06cc9`. The key, flag byte and count comparisons at
`0x4e56e3e..0x4e56e5e` distinguish a flag-only change from 0 to 1.
Zero in AL takes `0x5a61f2a` to the writer. After `0x5a6200a` returns
and the lock is released, the old ring is freed at `0x5a62061` and
`0x5a620f3 and 0x5a620f8` publish both halves of the descriptor. Poll 2 releases
0x600009000 and retains 0x600009018. Poll 3 releases the fresh 0x600009030
and keeps 0x600009018 without reading the clock. Poll 4 changes 1 to 3.
The byte differs even though `0x5079d6c` tests only bit zero for JSON.
This is a synthetic control, with no claim that live bools can contain 3.

Test results: [Before](before.log) contains the two E0433 diagnostics
with only the new tests applied. [Stale cache](stale.log) shows both new
tests failing when the assignment in `report_if_changed` is guarded by
`if cached.is_none()`. [Restored](after.log) gives 10 integration passes
and one selected library pass. Negative runs used
`c724ca43723a9efe801453ba760e398dc8e424ce`, unchanged in these files
and the runtime crate at the base above. The trace also rejects three
in-memory instruction changes after poll 1, reversing the branch,
requiring both fields to differ and replacing the low descriptor store
with a load. Six publications and four suppressions on unmodified bytes.

Runtime logs: commands below from repository root on Linux x86-64 with
Python 3.12.3, Cargo 1.97.1 (c980f4866), rustc 1.97.1 (8bab26f4f).
Cargo stdout retained for test runs, compiler errors for the baseline.
Pre-existing lifetime and bench cfg warnings omitted.

```sh
p=research/work-items/RE-012-node115-gossip-child-status/second-report
mkdir -p work/second7
export CARGO_TARGET_DIR="$PWD/work/w7/build" TMPDIR="$PWD/work/second7"
sha256sum artifacts/node/115/hl-node
python3 -B "$p/trace.py" > work/second7/replay
cmp "$p/trace.log" work/second7/replay
python3 -B research/work-items/RE-001-child-peers-status-line-115/verify.py
# With only tests applied, then with the implementation
cargo +stable test --locked --offline -q --manifest-path src/node-runtime/Cargo.toml --test child_peers_report --test gossip_child_status --test gossip_verification
# For the temporary stale assignment control
cargo +stable test --locked --offline -q --manifest-path src/node-runtime/Cargo.toml --test child_peers_report
# Restored implementation
cargo +stable test --locked --offline -q --manifest-path src/node-runtime/Cargo.toml --lib gossip_rpc::child
```

The static interpreter inherits the parent timer, allocator, clock,
uncontended lock and I/O models. Only rebuilt Rust ran. No captured
execution, byte equivalence, normalization, gate change or 1.95.0 build
is claimed. Next check whether a failed write changes the observed
publication order on the writer's exceptional paths.
