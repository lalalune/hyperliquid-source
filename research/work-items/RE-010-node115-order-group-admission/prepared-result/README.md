# RE-006 #3915 · Prepared order admission and success stores

Component orderbook, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `5c03735e278e53d954361ab5686127631f058399`. This extends the parent
RE-010 observation at the orderbook crate boundary. Compare the sibling
exchange-builder-fees and exchange-priority packets for helper semantics.

## Evidence

Change types: non-ui

Proof of change: The base crate returns late status alone. Its mode 3 empty
batch returns 0x6e with no way to supply a bid. After initial admission and
conversion, finish takes the 88-byte carrier and prepared rows. A bid of
100000001 in mode 3 now yields 0xb6 even on zero rows. At 100000000 the
empty result is 0x6e. Earlier admission can independently fail.

Observed ELF VAs (half-open) are in offline.log, including both readelf
FDEs. At 0x5565181 the consumer calls 0x59316a0 and reads the three vector
words only after 0x1a2. At 0x593176f and 0x5931784 input +24/+32 are saved
to stack +192/+176. RBX becomes input +40 at 0x59319cb. Stack +208 holds
the replacement vector. At 0x59319e8..0x5931a6f these and saved mode/bid
form the new carrier. NEG/JNO at 0x5931a9c singles out exactly 2^63 as
absent. Zero capacity still enters the builder path. The unsigned cap on
stack +288 (input +48) precedes the share check. Owner lookup is mandatory
even at zero fee. Approval compares unsigned and accepts equality. The
builder key starts at stack +296 (input +56). Both paths require mode 3
and nonzero bid to collect costs. Collection and requirement statuses
short circuit in that order before the unsigned balance check at 0x593208b.
The two successful priority exits join 0x5931acd directly.

At 0x5931acd..0x5931b2a the target writes status and output [8,96),
leaving [2,8) and [96,112) unchanged. replay.py propagates source byte
labels through decoded scalar and vector moves for assembly and success
stores, with stack origins above as premises. It compares all 112 bytes
against independently compiled Rust for eight fixtures per dispatch mode.
All 32 match. Flipping each output byte individually fails equality.
The script also checks branch, call and dispatch anchors. The control-flow
interpretation is manual. No captured execution or instruction emulation.

Test results: offline.log contains host versions, input hashes, static
records, debug and optimized tests, and Clippy. From repository root run

```sh
c=src/node115-order-group-admission
d=research/work-items/RE-010-node115-order-group-admission/prepared-result
n=artifacts/node/115/hl-node
readelf -SW "$n" | grep -E ' .(rodata|text) '
readelf -wf "$n" | grep -E 'pc=0*(59316a0|55650b0)'
python3 "$d/replay.py"
cargo test --offline --locked --manifest-path "$c/Cargo.toml"
cargo test --offline --locked --release --manifest-path "$c/Cargo.toml"
cargo clippy --offline --locked --manifest-path "$c/Cargo.toml" --all-targets -- -D warnings
```

Runtime logs: [offline.log](offline.log) covers synthetic inputs and
selected static instructions only. Rustc -O harness flags are in replay.py.
The crate retains its own Cargo.lock. No dependencies added.

## Limits

Checks supplies already resolved state and helper outcomes. This tests
ordering and handoff, excluding alias lookup, allocation, inactive error
bytes, initial checks, conversion and fills. Descriptor snapshots are
opaque, including potentially inactive tail bytes. No two-build identity,
compiled window, mask, relocation closure or gate requested. Next trace
the helper failure payloads at 0x5931ec7, 0x593209d and 0x593219c.
