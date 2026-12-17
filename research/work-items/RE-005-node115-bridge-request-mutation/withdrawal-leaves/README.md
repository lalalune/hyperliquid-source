# RE-005 #3917 bridge withdrawal leaf cleanup

Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
Base 4a49a3768f0d972a204aa5081d1263aee4b00787. From repository root

~~~sh
d=research/work-items/RE-005-node115-bridge-request-mutation/withdrawal-leaves
rustc -V
cargo -V
python3 "$d"/replay.py
for profile in '' --release; do
cargo test --locked --offline --manifest-path src/bridge/Cargo.toml $profile -- --test-threads=1 2>/dev/null |sed -E 's/finished in [0-9.]+s/finished/; /^$/d'
test ${PIPESTATUS[0]} = 0
done
(cd "$d" && sha256sum -c MANIFEST.sha256)
~~~

## Evidence

- Change types: non-ui
- Proof of change: src/bridge/src/state.rs previously stopped on any cleanup tree. Under valid parentless leaf invariants it now emits one terminal release even at length zero. Null root skips height and length. Taller trees still stop. Selection itself is unchanged.
- Test results: src/bridge/tests/withdrawal_selection.rs covers both fields on both sides, null with poisoned metadata, lengths 0, 1, 11 and invalid 12, and prior calls before a taller tree. All 22 integration cases passed in both profiles using src/bridge/Cargo.lock. Replay rejected 48 single-bit changes.
- Runtime logs: offline.log contains tools, complete six FDE disassemblies with VA bytes (file offset VA minus 4096), comparison and offline tests with durations removed. No node execution.

## Findings

0x452ef20 invokes 0x3909890 then 0x39114d0 for tree fields.
0x452dd80 invokes 0x3911120 then 0x3909ff0. Each wrapper initializes
two iterator ends and remaining count, forcing absent state and zero
count on null. Each loop repeats on nonzero first result qword.
At 0x3909ffe remaining zero branches to 0x390a086. Otherwise the
decrement precedes traversal and 0x390a249 returns node, height and
index. Exhaustion clears presence and 0x390a10e returns zero after
any final release. A valid single leaf never climbs, so discarded
handles cannot change the release sequence. The terminal size pairs
are 1160/1256, 808/904, 368/464 and 16/112. The 96-byte difference
and eight-byte edge scaling imply twelve children and eleven keys.
InvalidStorage is a fixture bound, not a recovered error.

First-field FDE comparison yields 834/938 raw equal and 746/746 after
excluding 40 four-byte layout operands and eight RIP displacements.
Replay verifies equal destinations including shared trap data. No
allocator internals, unwind, compiled Rust identity, registration or
gate claimed. Next verify release order when a child is exhausted.
