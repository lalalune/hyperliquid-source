# RE-007 #3916 risk — duplicate queued hits across both take variants

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
at base c0a3bf53b84169ed8457d8d33bd7a2e1ea373af8. Change types: non-ui.

## Reproduce

From repository root on Linux x86-64, fresh outputs, toolchain and
hashes in results.txt. Only the independent Rust executes natively.

```bash
set -eo pipefail
q=research/work-items/RE-007-node115-nested-key-iterator-source/queued-events
for i in a b; do bash "$q/replay.sh" work/queue-$i | diff - "$q/results.txt"; done
cargo test --offline --locked --manifest-path src/node115-oracle-nested-keys/Cargo.toml
```

## Evidence

Proof of change: ../filtered-events had no pending rows. ../live-take
entered at take. This comparison joins Rust dispatch to State::take
and follows the actual static dispatch through collection, removal,
event writes, repeated heap pops, deferred growth and reinsertion.
ELF VAs in dispatch order follow.

Dispatch | Visitor | Live builder call | Builder boundary
---|---|---|---
0x5a164d0 | 0x5a17dd0 | 0x5a17f97 | 0x5182b60
0x5a16b10 | 0x5a18550 | 0x5a186b0 | 0x5182640
0x5a17150 | 0x5a18190 | 0x5a18357 | 0x5182b60
0x5a17790 | 0x5a18840 | 0x5a189a0 | 0x5182640

Runtime logs: results.txt gives FDE bounds and hashes, direct call
bytes, growth relocation, full shadow samples and LF transcript digests.
Visitor bodies are in ../filtered-events, dispatch in ../dispatch-drain,
removal in ../live-take and growth in ../deferred-growth. The relocation
at 0x64e5c18 leads to 0x43bbc60 then 0x43bd550. Observed requests
range from 160 to 2560 bytes. Each run compares builder variant, full
88 or 104 byte input, book pointer as market index or spot context+144,
event bytes [0,136) and [152,192), surviving map rows and every restored
40-byte heap entry in physical order. No sorting of the returned heap.

A filtered selection of 39999 skips the snapshot for wanted 10000.
The first queued hit for the same address and key passes live word
zero, yet removes the filtered row and selects perpetual market 3.
A second hit removes the live row and selects market 1. The third
is deferred. Spot uses the same take order. This is observed on
constructed inputs. Reachability of such overlapping rows is unresolved.

Test results: 72 cases per dispatch, sizes 1,3,5 with one to three
copies, 9999 and 10000, mixed selection and missing keys. Each matched
198 filtered and 474 live events. Two optimized builds agreed, including
after replacing the preliminary deferred reserve hook with actual growth.
Changing live tag one to zero in memory reached the checked market failure
in both perpetual callers and changed both spot outputs. Seven Cargo
tests and make verify passed. make catalogue-check reported stale shared
README.md at this base, outside assignment.

## Limits

Builders use synthetic 120-byte output based on variant and final
payload byte. Memory primitives, allocator endpoints, marker drop and
market failure are hooked. Event storage has spare capacity. No tree,
padding, panic, byte identity, registration or full gate claim. Next
follow event vector growth with a nonempty prefix and compare the
success and failure states after live removal.
