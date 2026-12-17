# RE-008 #3928 staking tree member weights at quorum

Linux x86-64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
at ecd82e08251aa732c51c72c6913a2babfc8b572b. MIT. Which key receives
each reduced value when the epoch contains an internal member node?

## Reproduce

Repository root, static offline. Only independent Rust runs natively.
Toolchain and source hashes in offline.log. Existing lock. Rustc opt-level
0 and 3, projection edition 2021, probe and weight comparison edition 2024.

    r=research/work-items/RE-001-node115-staking-reduction
    d=$r/i3928-member-tree
    python3 "$d/check.py" | diff -u "$d/offline.log" -
    for p in i3928-profile-weighted i3928-voter-tree; do
      w=$r/$p
      diff <(grep -Ev '(lib|weighted).rs ' "$w/offline.log") <(python3 "$w/check.py" | grep -Ev '(lib|weighted).rs ')
    done
    cargo test --locked --offline --manifest-path src/node115-staking-projection/Cargo.toml
    make verify catalogue-check

## Evidence

Change types: non-ui
Proof of change: ring_quorum formerly rejected all tree members. The
private walk_tree visitor in lib.rs now supplies the node and slot
alongside the value to profiles/vote/store/quorum/weighted.rs. Existing
value-only projections ignore the two extra arguments.
Runtime logs: [ten full FDE disassemblies, row hashes and AL](offline.log).
Test results: 402/402 vectors and decisions at both levels, 128 true.
15 projection tests, 550 vote submissions and 96 collector regressions
passed with only the two source hashes changed. make verify passed on
the base, catalogue-check reported stale README.md there.

## Implementation and comparison

Start at ELF VA 0x36c7f70 with a single epoch 77. Follow 0x4551810,
0x36c80d4 and 0x36c8159 into 0x3bcb550. Observe the returned vector
from 0x3dd9480 at 0x3bcb595 before sorting. Both 0x3dd94fd and
0x3dd97a5 call 0x37c5530. At 0x37c5701..0x37c5717 RAX resolves
node + 32*i and RDX resolves node + 0x168 + 72*i. Parent at 0x160,
edge/length at 0x480/482 and children at 0x488 agree with the earlier
value walker. Compare every byte of each 40-byte row and follow the
selected leaf into 0x422e0f0 through final return. No masks.

## Results and limitations

1..20 members x five schedules x four voter sets plus empty and null
roots. Includes a dominant separator at slot 7 of 13 (one-based),
exact two thirds, saturation, total overflow and absent keys. Controls
change descriptor displacement, key stride and saturation. The stride
mutation violated sorted order on the 13-member example, so case 25
checks a two-key example that preserves the sort precondition. Missing
child, duplicate and slot overflow are Rust-only rejection controls.

Assume valid links. Supply successful allocation, free and memcmp.
Short sort, dedup and zero rotation are identities on verified sorted
unique rows. No long-sort, bulk, unwind, compiler placement, byte
registration or full gate claim. Next test the 64/65 materialized
weight transition and tree lookup inside the selected fold.
