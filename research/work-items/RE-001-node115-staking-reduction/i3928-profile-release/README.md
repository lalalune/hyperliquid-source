# RE-008 #3928 staking profile ownership after epoch selection

Linux x86-64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
working revision af12ba9919c120110ecd42451c03d0837f191476. Which allocations
does the successful profile consumer release and in what order?

## Reproduce

From the repository root, Linux x86-64, versions and source hashes in offline.log.
MIT, existing dependencies and locks. Only new Rust runs natively.

    d=research/work-items/RE-001-node115-staking-reduction/i3928-profile-release
    python3 "$d/check.py" | diff -u "$d/offline.log" -
    for c in staking-projection validator-epoch-ring staking; do
      cargo test --offline --locked --manifest-path src/node115-$c/Cargo.toml
    done
    make verify catalogue-check

## Evidence

Change types: non-ui
Test results: 15 projection, 8 epoch and 68 staking tests passed.
Proof of change: Previously construction stopped at output. Now 217/217 returned sets match including 278 ordered calls, zero masks.
Runtime logs: [Full FDE bytes, prior output digest and traces](offline.log).

ELF VA 0x44d805c and 0x44d6f05 call FDE [0x3934540,0x3934891)
after comparison. Null root skips height at 0x3934551. Descent uses
+0x220, ascent +0x210 and edge +0x218. The count at +0x21a
determines when a child is exhausted. Calls at 0x393469a, 0x3934815
and terminal jump 0x393484f pass address, size and zero through
slot 0x64df4a0. Record arguments only, with no allocator execution.

## Implementation and comparison

Independent no_std profile_build::visit_releases traverses the built arena
in postorder. It checks links and total cardinality on valid builder output.
Invalid views are local rejection controls, outside target equivalence.
check.py replays sibling profile-output/chain.py, checks the historical
results after source hash lines and reuses its successful outputs in order.
The interpreter starts at the destructor with a synthetic return address.
The prior entry probe helper builds both Rust sources with rustc -O,
edition 2021. No masks. Last four rows corrupt length, root child,
first leaf edge and count. Two target immediate changes independently
alter observed release sizes.

## Results and limitations

No timeouts. Normal return only, heights zero through two. Excludes panic,
allocator internals, arbitrary malformed native structures, compiled identity
and two-build checks. No gate or registration. Next connect caller status,
comparison result and active epoch update to this ownership trace.
make verify passed. catalogue-check reported unrelated stale README.md on the working revision.
