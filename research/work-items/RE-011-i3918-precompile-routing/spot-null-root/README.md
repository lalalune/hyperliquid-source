# RE-011 #3918 empty tree handoff during spot pricing

Component evm, Linux x86-64 #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference 62fd7a294b26a5ab68c5d65f02b11cef8292bb6d.
Independent Rust in src/evm/src/precompiles.rs.

## Reproduce

From repo root at this packet revision with the logged tools, cached
locked EVM dependencies and Python Capstone for earlier controls

```sh
q=research/work-items/RE-011-i3918-precompile-routing/spot-null-root
bash "$q/replay.sh" >work/null.log && diff -u "$q/offline.log" work/null.log
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

For before.log copy the packet to the reference checkout and capture
stdout from bash "$q/check.sh" through its failed debug assertion.

## Evidence

Change types: non-ui
Test results: 6936 new comparisons and 98473 earlier controls plus 38 EVM tests per debug and release build. Baseline make verify passed. Shared README.md stale under make catalogue-check.
Proof of change: before.log has 552 mismatches, offline.log zero after changing SnapshotBooks::levels to skip the length load for a null tree.
Runtime logs: offline.log records toolchain, hashes, FDEs, ELF VA disassembly and Rust results. Static analysis only.

Both 0x469f4be and 0x469f5fe bypass the length load for a null root.
Height is still fetched. RDI (zero on that edge) goes to rsp+0x58,
iterator+0x40. Calls at 0x469f5c6 and 0x469f6ff reach 0x37c5dd0,
which tests remaining before the tag and returns null at 0x37c5e13.
The caller supplies level zero. Local 0x46df360 constructs the same
iterator. The peer's second tree therefore needs 224 row bytes with
a null root, 232 otherwise.

The fixture forces a first-side zero complement so both paths use
the local median of 10,90,50 once peer iteration finishes. Cut every
row byte for direct and encoded requests, varying root, height and
length including poisoned skipped fields. A non-null root with
positive count and empty leaf or impossible height stays unavailable
by adapter policy. The full decoder still requires a complete record.
No native panic, later iteration, compiled identity, normalization,
registration or gate claimed. Next connect the dispatcher to context
reads before invoking spot pricing.
