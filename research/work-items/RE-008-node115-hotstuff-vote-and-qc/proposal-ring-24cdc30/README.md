# RE-008 #3926 consensus proposal source deque and deferred batch loads

Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
Base 30a7c5c024630954353c167e2dde31b94e477030. Independent MIT Rust
and the standard Rust alloc implementation via VecDeque::iter.

## Reproduce

Run at repository root. Versions, Cargo.lock and source digests are in
after.log and trace.log. The script checks the saved compiler output by
default. Pass --emit to generate it in a fresh packet.

```sh
r=research/work-items/RE-008-node115-hotstuff-vote-and-qc
for p in proposal-ring-24cdc30 proposal-time-limit proposal-prefix-watermark; do
  bash "$r/$p/replay.sh" | diff - "$r/$p/trace.log"
done
python3 "$r/proposal-sort-26d3cc0/compare.py" | diff - "$r/proposal-sort-26d3cc0/trace.log"
cargo test --offline --locked --manifest-path src/node115-consensus/Cargo.toml
make verify catalogue-check
```

## Evidence

Change types: non-ui
Proof of change: before.log shows the missing iterator input and caller. The new ProposalStep method consumes ring records, defers size resolution until after exclusion and time checks and passes the original keys to stable ordering and prefix selection.
Test results: 70 tests passed. Earlier deadline, prefix and sort replays unchanged. Base make verify passed. catalogue-check failed on shared stale README.md (exit 2).
Runtime logs: after.log and trace.log include offline results, disassembly and controls. Only compiled reconstruction and synthetic fixtures ran.

## Observations and interpretation

ELF VA 0x2e145b9 passes state+0x280 to the direct call at 0x2e145c8.
Its result supplies four pointers. The caller sets tag 2, entering
0x2e146de and swapping to the second run on exhaustion. This path skips
the other iterator helper at 0x238f540. Each step advances 120 bytes,
using +0 for the hash and +32 for the original three-word timestamp.
At 0x2e14a73 the value-relative +72 load corresponds to row +104. Its
pointee +32 provides size. The adjacent word becomes candidate +8.
The Rust resolver models only this size read. Opaque bytes, ownership,
allocation and the meaning of the adjacent word remain open.

The static oracle constructs both pointer runs from head, capacity and
length. It compares read order, selected hashes and watermark with the
compiled Rust caller for every head and length of seven capacities.
10946/10946 match including 5329 split runs. Synthetic exclusions 2
and 3 straddle the time check. ID 11 consumes the entire byte budget.
A separate test exercises saturated deadline ties and missing ancestry.

## Controller registration candidate

rust-alloc VecDeque::iter at [0x24cdc30,0x24cdc96). One complete FDE,
102/102 raw bytes equal on both standalone builds of proposal_ring.rs
with rustc +1.95.0 --edition=2024 -O --crate-type rlib. No masks,
relocations or external calls in the helper. compiler.hex contains only
compiler output at offset zero. body.json binds source, label, offsets,
digest and result. The slice pair alternative produced 91 bytes. All
102 individual byte flips and 12 caller edits were detected. No caller
byte identity or full gate claim. Next resolve the state exclusion
lookup at 0x24c58a0 and the index bound at 0x2e14a60.
