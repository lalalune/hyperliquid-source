# RE-007 #3916 copied filtered ring state

Risk, Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base f532e3b17810b9fc8a70271cb81c02f0250eeaf0. Does the +144
disagreement from cursor-lockstep survive the collector copy and affect
the vector or allocation requests?

## Reproduce

From root with fresh directories under work/, rustc 1.95.0, Python 3.12.3,
Capstone 5.0.7 and GNU objdump 2.42. Static offline interpretation only.

```bash
set -eo pipefail
q=research/work-items/RE-007-node115-nested-key-iterator-source/copied-ring
bash "$q/replay.sh" work/copy1 | diff - "$q/results.txt"
bash "$q/replay.sh" work/copy2 | diff - "$q/results.txt"
cargo test --offline --locked --manifest-path src/node115-oracle-nested-keys/Cargo.toml
```

## Evidence

Change types: non-ui

Proof of change: Replay verifies inline-walk/results.txt including both
compiled tree helpers, Rust source hashes and all walker relocations.
The interpreter runs the exact collector FDEs at ELF VA 0x5b90730
and 0x5b918f0 with either their original walkers at 0x5acec10 and
0x5acf070 or the independent 1121-byte Rust candidate at each address
in separate decoder views. See collector-growth for allocator hooks.
At +0x7f the copy transfers all 288 bytes after one successful poll.
Each fixture opens an A ring, then a B tree and a C supplement.

Test results: Two builds agreed and three Cargo tests passed. Both
collectors transferred unequal snapshots for all 225 length/head pairs
at capacity 15, including full rings. All bytes outside [144,152) agreed.
Every vector matched in length, capacity, 20-byte addresses and keys.
Allocation sizes and counts of reads overlapping the copied word agreed.
All observed subsequent reads had tree tags. Replacing that word in
the copy with u64::MAX preserved results in all 900 runs. Redirecting
the adjacent selection reference at +152 to one instead of zero changed
the second row to A/1 in all 840 runs with at least two ring entries.

Runtime logs: results.txt includes collector bytes, sample vectors and
SHA-256 over target snapshot, candidate snapshot and Python repr of
(rows, allocation sizes, read count) in length then head order.

## Limits

No code masks. Row padding excluded. Shared decoder, simulated successful
allocation and synthetic states limit this observation. The differing
store still prevents raw state identity. No gate or registration requested.
Next identify which caller inputs initialize the two optional children.
