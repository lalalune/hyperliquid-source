# RE-008 #3926 · Heartbeat configuration refresh

Worker part-consensus-19, Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `1ea8993f74015a72e62f4db038bac89fd5754044` plus this packet's commit.
The prior [query analysis](../RE-008-node115-heartbeat-query-static/EVIDENCE.md)
left configuration updates open. The row query took already selected parameters.
The new heartbeat_refresh.rs supplies that transition and feeds the existing
query, using node115-time-producer's DateTime and classifier through the
existing dependency. The independent local bucket model remains separate.

## Observations

[Offline disassembly](offline.log) uses ELF VAs. The verifier checks six
.eh_frame records with signed PC-relative starts, complete instruction
partitions, direct jump destinations and selected calls. At 0x5a71e36 the
caller forms self+0xb0, passes it to 0x57d37c0, then uses it at frame+0x50.
The return value does not gate collection through 0x4d55380 and 0x5b72830.
The classifier 0x5a30130 compares against +0x18 and checks +0x20.

The timer call via 0x64e0008 gates the lookup via 0x64e0a10.
The latter resolves to 0x15027d0, whose success stores two words and a
zero third word. Tag 1 skips loading. The comparison at 0x57d384a uses
signed greater, unsigned greater and finally unsigned below-or-equal to
reject ties. The load call at 0x57d3883 returns a byte at result+8.
On tag 2 the only direct configuration store reachable on normal control
flow writes +0x40. The other branch stores the payload, tag and all three
stamp fields, clears +0x40 and returns true. The verifier follows direct
branches with calls assumed to return. It does not model callee writes.

## Interpretation and limits

Model the fields as threshold, flag, retained error and last successful
modification timestamp. A failed load leaves the previous classification
active and permits a retry with the same newer stamp. A lookup miss preserves
the load error. Providers supply the timer decision, processed timestamp
and decoded result. The native lookup supplies zero nanoseconds even though
the comparison checks all three words. High-bit test lanes are synthetic
comparison controls. File parsing, timer internals, logging, unwinding,
native layout and application wiring remain open. No captured execution,
compiler identity, registered bytes or gate credit. The unregistered
0x57d37c0..0x57d3a38 is a semantic lead only.

## Evidence

Change types: non-ui

Test results: Python 3.12.3, Capstone 5.0.7, Rust 1.95.0 on Linux x86-64.
An initial make verify rejected an edit to heartbeat.rs pinned by the heartbeat-rows packet. Restoring it and exporting a sibling module from lib.rs preserves that evidence.
155 consensus tests passed including [two new tests](rust.log). Existing
vendored secp256k1 cfg warnings. Full repository suite left to integration.

Proof of change: changing the JBE at 0x57d3865 to JB in a private byte
copy preserves its destination but admits equality. The verifier rejects
the altered instruction. The Rust test forbids a loader call on equality
and checks failed-load fallback, retry, error clearing and row suppression.

Runtime logs: [static check](offline.log) and [Cargo excerpt](rust.log).
Replay from the repository root with the authenticated capture.

```sh
make doctor
make verify
p=research/work-items/RE-008-node115-part-consensus-19-proof
python3 "$p/verify.py" >work/p19out
cmp work/p19out "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
rustfmt +1.95.0 --edition 2024 --check src/node115-consensus/src/heartbeat_refresh.rs src/node115-consensus/tests/heartbeat_refresh.rs
cargo +1.95.0 test --manifest-path src/node115-consensus/Cargo.toml --locked --offline -j2
```
