# RE-009 #3923 ABCI history split panic edges

Linux x86-64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
at f00aaa6bfb03b4c52d03ea4b3193ee0ce6fe956c. Static ELF VAs only.

## Evidence

Change types: non-ui
Proof of change: history-rank left the split caller unequal and panic data
open. In both 1276-byte FDEs (0x4de4560 and 0x4de55d0), the unsigned
borrow after subtracting partition rank from length jumps to +0x473.
An empty root pointer with nonzero tree length instead jumps to +0x48c.
These are defensive branches. Neither condition is asserted reachable
with valid histories. The first passes an 18-byte literal with encoded
length 37 and vec_deque/mod.rs 2539:9. The second passes btree/map.rs
1569:44 to unwrap_failed. Both pointer relocations resolve to identical
path bytes across the node and the linked VoteHistory::split_off build.
The latter reaches panic_fmt via panic with the 43-byte unwrap message.

Runtime logs: results.json records complete FDE hashes, guard excerpts,
two 38-byte tails, four whole helpers, RIP fields, RELATIVE slot targets,
location bytes and zero-based differing offsets. tests.log strips the
checkout prefix. Reproduce from repo root with assertions enabled,
Python 3.12.3, Capstone 5.0.7, GNU binutils 2.42, Rust/Cargo 1.95.0.

    p=research/work-items/RE-017-node115-digest-reference-handoff/split-panic
    python3 -B "$p/verify.py" | diff -u "$p/results.json" -
    CARGO_PROFILE_RELEASE_LTO=thin CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS=true cargo test --offline --locked --release --manifest-path src/node115-digest-reference-handoff/Cargo.toml --test history --test demotion -- --nocapture

## Comparison and limits

Test results: two independent offline release builds of ../history-rank
agree on the extracted records. Three production tests passed (48,730
flat and 3,933 tree cases). No captured execution. Twelve mutations
rejected including eight redirected edges. Of 192 bytes (76 caller,
116 helper), 61 differ, all within decoded RIP disp32 fields. Only
those fields are allowed to differ. Full helpers start at 0x1680c10,
0x1680e60, 0x1680e80 and 0x5c826c0. The final edge to 0x5c78380
is pinned separately on each side, without proving destination identity.
No whole split match, panic runtime, unwind, new registration or gate.
Next compare overflow versus allocation failure on the flat split.
