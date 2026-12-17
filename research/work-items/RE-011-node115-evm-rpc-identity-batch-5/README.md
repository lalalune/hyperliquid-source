# RE-011 · #3922 · Cancellation during four block store queries

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `1c162cd08`. When a handler is abandoned, which suspended reads and
store handles must be released, and in what order?

## Evidence

- Change types: non-ui
- Proof of change: [Block queries](../../../src/evm-rpc/src/block_query.rs) consume the existing shared selector read. [Nine previously unregistered handler destructors](records.json) reproduce the nested state checks, cleanup order and unwind arms. Each belongs to an individual evm_rpc future via its paired poll slot. This measures the generated cleanup for these specific handlers only.
- Runtime logs: [Offline Rust rebuild and tests](offline.log). No target execution.
- Test results: Two rustc 1.95.0 builds agreed. Crate tests cover completion after suspension, missing selector, index extremes, upper limb zeroing, four failed reads and cancellation. Per-body controls reject a changed state tag, short extent and missing relocation.

Run from the root with Python 3.12 and GNU objdump 2.42.

```sh
p=research/work-items/RE-011-node115-evm-rpc-identity-batch-5
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py"
cargo +1.95.0 test --offline --locked --manifest-path src/evm-rpc/Cargo.toml
objdump -d -Mintel --start-address=0x29eb250 --stop-address=0x29ebed6 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x2a0b330 --stop-address=0x2a0ced9 artifacts/node/115/hl-node
```

## #115 observations

ELF VAs. Starting with the request polls in [batch 4](../RE-011-node115-evm-rpc-identity-batch-4/records.json),
the verifier decodes the RIP-relative LEA of each handler table and its
RELATIVE slots at +0 and +24. It checks the paired poll's direct call to
the store and that store's direct call to 0x2a0bf50. The following offsets
are bytes in the handler frame, in comparison order.

| Handler | Destructor | State offsets |
| --- | --- | --- |
| Block by hash | 0x29eb250 | 544, 504, 482, 457 |
| Block by number | 0x29eb360 | 457, 450, 425 |
| Count by hash | 0x29eb950 | 544, 520, 497, 473 |
| Count by number | 0x29eb9c0 | 456, 449, 425 |
| System transactions by hash | 0x29eb740 | 568, 544, 481, 457 |
| System transactions by number | 0x29eb8e0 | 472, 465, 441 |
| Transaction by number and index | 0x29ebe70 | 480, 473, 449 |
| Transaction by hash | 0x29eb5a0 | 560, 536, 481, 457 |
| Transaction by block hash and index | 0x29ebc30 | 576, 552, 489, 465 |

Only outer state 3 owns the store. Each subsequent state must also be
3 to reach 0x29e6c90. Hash lookups have an extra suspension level.
The normal path tail-jumps to 0x29e4c10. Unwinding from the inner drop
calls 0x29e4c10 and resumes through 0x63f0a50. Double panic uses 0x64df4c0.

The four store polls copy 0x378 bytes on a hit. At 0x2a0b784 the block
conversion through 0x64e2258 receives the flag saved at +299.
At 0x2a0c715 the count path loads a word later stored at output +16,
with 24 zero bytes above it. At 0x2a0cd71 the index passes in rdx
to the call through 0x64e2250. At 0x2a0bdc8 the system path forwards
the retained 24-byte vector and client to 0x232dff0. The other three
paths release the vector of 288-byte elements. Receipt and block type
names are inferred from use. The Rust traits leave their conversion
methods open.

## Comparison limits

Edition 2021, -O, overflow checks, one codegen unit, ThinLTO, save-temps.
Only the rebuilt object sections enter bodies.bin. Five 111-byte and four
102-byte full FDEs yield 783/963 raw equal bytes, 783/783 equal outside
45 four-byte PLT32/GOTPCREL fields, zero relaxations. Zero raw-equal
bodies, nine normalized-only, zero unmatched. The registry gains 963
bytes of handler-specific cleanup. These FDEs are outside the 48 direct
location references. No gate change.

The offline harness adapts batch 3's reader and child models. It builds the selector library from the local crate. Its opaque
store uses a borrowed reader to isolate release in one destructor. Field
ownership inside the real store, the two destructor callees, code behind
the conversion traits, linked relocations and unwind tables remain open.
The poll bodies themselves earn no credit here. The [batch 3 mismatch](../RE-011-node115-evm-rpc-identity-batch-3/README.md)
still stands. Next resolve the concrete error conversion and retained
block layout inside the four callers.
