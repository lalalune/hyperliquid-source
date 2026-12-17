# RE-006 #3915 | Drain eligible TWAP keys before dispatch

Component orderbook. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base c11e06ce6e7d960305f5fbcb99dfb28c61a6df70. Independent Rust in
src/node115-orderbook/src/twap.rs uses the existing tracker and Cargo.lock.

## Reproduce

Linux x86-64, Python 3.12.3, Capstone 5.0.7, GNU readelf 2.42 and rustc
1.95.0 (59807616e). From repository root, with no captured execution

```sh
p=research/work-items/RE-006-node115-twap-advance-source/due-batch
python3 "$p/check.py" | diff - "$p/trace.log"
cargo test --offline --locked --manifest-path src/node115-orderbook/Cargo.toml
```

## Evidence

Change types: non-ui

Test results: after.log records 20 passing tests including four drain fixtures.
before.log is the first diagnostic from adding tests/twap_drain.rs to the
base with the Cargo command above plus `--test twap_drain`, before adding
the last integration case. The base lacked the scheduler batch operation.

Proof of change: all four owners have a 0x48d-byte FDE. ELF .text VA equals
file offset plus 0x1000. The table follows direct calls at drain +0x44d
and collector +0x6d and +0x24e into the RE-006-twap-slice-115 bodies.

| Drain VA | Collector VA | Slice VA |
|---|---|---|
|0x5a15290|0x5b315b0|0x5a33760|
|0x5a15720|0x5b2fd20|0x5a31640|
|0x5a15bb0|0x5b2ee50|0x5a32be0|
|0x5a16040|0x5b2f650|0x5a305e0|

Runtime logs: trace.log includes the first full drain, twins' calls, FDEs,
hashes, indirect bindings, pop prefix, collector entry and slice xrefs.
Static comparisons check every non-call byte and every call opcode, resolving
all ten disp32 operands per drain separately. Sixteen in-memory mutations
alter lookup branches, the inclusive time test and dispatch. The comparator
rejects each against the original first drain or the expected call destination.

## Observations and interpretation

At 0x5a15330 the root supplies id +0, date/time +8/+12/+16 and user +20.
Ring misses at 0x5a15474 and 0x5a154db reach distinct calls to 0x4ecae60
before checking time. Tree misses converge on these same paths. This helper
decrements length at +16 and moves the last 40-byte entry to the root on
the multi-element arm. The membership interpretation uses the lookup
contracts in RE-006-twap-advance-115. Neither hit arm reads the stored
order time. Signed date then unsigned seconds then unsigned nanos compare
the queued timestamp to now at 0x5a154e1..0x5a15511. Equality reaches
the third pop via JBE. A later live root exits without popping.

At 0x5a15615..0x5a1563f the loop appends user at +0 and id at +24 in
32-byte records. Only after the loop does it pass the vector iterator to
the collector. The inferred Rust API returns a batch of logical pairs for
execute_slice. It preserves duplicate keys, drops missing heads even in
the future and leaves later entries behind a live future root. The tests
also cover a catch-up exactly to now, isolating requeues from this batch.

## Results and limitations

Four drain FDEs compared to one another, no compiled Rust window or gate
requested. Canonical non-leap dates and the parent heap ordering contract
are assumed. Logical maps replace ring/tree storage. Native iterator ABI,
allocation, pop sift details, unwind and downstream result handling remain
open. Next compare the complete pop at [0x4ecae60,0x4ecb284) and its
child/tie selection against a Rust heap specialization.
