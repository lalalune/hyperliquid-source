# RE-010 #3924 occupied modify in paired deques

Action-dispatch, Linux x86-64 artifacts/node/115/hl-node SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base de3329049147108cec4ceab63bc2234c9da91f75 stopped at ExistingReferrer
(before.log from importing the new function against the old rlib).
Independent src/node115-referral-code/index/insert/occupied.rs
2e19a815bd54466b2c48f7cbbdeea79b19fb0737eb2bd751dbf914cbd28bbada
continues modify_with_buffers. Cargo.lock unchanged.

## Evidence and interpretation

offline.log checks FDEs and selected VA bytes (file offset VA minus 4096).
The occupied value is at 104*physical_index+24. Requested lookup 455c290
feeds the owner comparison at 3c19936, combining 16 bytes with four more
before the a7 exit. The 4556ea0 search uses the old descriptor.
At 3c19d5f suffix length >= prefix length advances the head, then
4579e10 moves the shorter segment. After decrement the new lookup
3cc9c90 feeds 45479a0 (deque-registration covers insertion).
3c1a104 replaces the descriptor and writes +72 quota and +64 zero,
leaving the 40 intervening bytes alone. Same owner still removes and
reinserts. Allocation IDs model independent string ownership.

## Reproduce

Repository root, Python 3.12.3, tool versions in offline.log.
address-index imports volume-deque for rustc --edition=2021 -O and
parent verification. Only the independent Rust executes.

~~~sh
r=research/work-items/RE-010-node115-referral-code-source
for k in deque-registration full-deque initial-deques modify-deques occupied-deques; do
  python3 $r/$k/replay.py | sed 's/ *$//' | diff - $r/$k/offline.log
  sha256sum -c $r/$k/MANIFEST.sha256
done
cargo test --offline --locked --quiet --manifest-path src/node115-referral-code/Cargo.toml
~~~

## Results and limitations

All four prior replays passed before updating the live module digest.
15 tests passed. Independent sorted lists and target head inequalities
matched all 2080 updates across every rank for sizes 1..64, both headers,
live rows and string allocations. Includes empty and 100-byte codes,
nonzero history sentinels, 2079 last-byte owner conflicts, 2080 invalid
allocation controls and 26 operand mutations. Assumes consistent unique
indexes and successful allocation. Dead slots, padding, corrupt input
behavior on target and authorization excluded. No compiled match, masks,
registration or gate claimed. Next trace occupied owners in trees.
