# RE-010 #3924 · SetReferrer in both inner routers

Component action-dispatch, Linux x86-64 node #115, artifacts/node/115/hl-node
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Investigation base 5c03735e278e53d954361ab5686127631f058399.
The parent packet reconstructs the state writer. The text-handlers packet
compares the outer admission path. This separate MIT Rust experiment tests
the two inner calls from RE-010-node115-inner-dispatch, index 26.

## Evidence

All coordinates are linked ELF VAs with exclusive ends. The signed table
words at 0x60a3c8 and 0x927b70 select 0x2bdc781 and 0x55fa67e. Each arm
advances the payload by eight, copies the 20-byte user and calls at +35.
The calls resolve to full .text FDEs 0x23853b0..0x2385465 and
0x532ec80..0x532ed35. Each ends with the error return. offline.log
contains both arms through the call, target and object bytes and hashes.

Both wrappers copy 12 bytes from context +0x60. The unsigned branch at +34
admits 100 bytes and rejects 101, using length at header +16. Rejection
stores 0x158 at output +16 and the header address at +24, skipping the writer.
The admitted path passes context +0x7d8, user, string data and length and
the local time copy. Both calls at +73 use slot 0x64e50b0 with RELATIVE
addend 0x3c17590. Word 0x1a2 yields tag 14. Otherwise seven aligned
16-byte transfers forward the error at +16 and the wrapper returns tag 15.
This also explains why missing-profile success in the parent can surface
without a binding write. No separate admission call occurs in these bodies.

## Reproduce

From repo root with Python 3.12.3 and rustc 1.95.0 (59807616e, LLVM 22.1.2)
on Linux x86-64. The script runs rustc --edition=2021 --crate-type=lib
--emit=obj -O -Coverflow-checks=yes nested.rs in fresh work directories.
It never links or runs the projection or capture.

```sh
p=research/work-items/RE-010-node115-set-referrer-source/inner-wrappers
mkdir -p work
python3 -B "$p/replay.py" > work/set-inner.log && cmp work/set-inner.log "$p/offline.log"
cargo test --locked --offline --manifest-path src/node115-set-referrer/Cargo.toml
sha256sum -c "$p/MANIFEST.sha256"
```

## Implementation and comparison

Change types: non-ui
Test results: two builds equal, four parent state tests passed.
Proof of change: plain >= 101 produced 175/181 raw matches per body.
Using the capped length idiom from RE-010-node115-text-handlers removes
both remaining non-relocation differences at +33 and +34.
Runtime logs: offline.log records 177/181 raw per body and 364 rejected
controls, flipping bit zero at each byte including the displacement and
changing the writer addend separately for each body.

Controller proposal for both records.json entries in order: rebuilt.hex,
hex offset 0, first-party clean-room rebuild, relocation pointers
[0,"relocations"] and [1,"relocations"]. Only GOTPCREL +75..79 (addend -4)
is masked. Both destinations are independently checked. Across two bodies
0 raw equal, 2 normalized only, 0 unmatched. No gate requested.

The Rust layout is a compile-only inference. Padding, error range endpoints
and opaque writer declaration constrain code generation. This subset enum
cannot represent arbitrary native errors. No runtime ABI, writer identity,
unwind metadata match, upstream authorization or whole-node claim.
Next compare the admitted writer's exact code lookup and missing-code exit.
