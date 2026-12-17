# RE-008 #3928 staking single-vote submission

Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
at cb18f4c34278aebd742da4496d08923dd4b5abde. MIT.
Can the active epoch and submitted epoch remain distinct through
admission, mutation, quorum crossing and cleanup?

## Reproduce

Repository root, offline. Existing locks. No target execution. Rustc -O
editions 2024 for epoch-ring and probe, 2021 for projection. Versions
and active hashes are recorded in offline.log.

    p=research/work-items/RE-001-node115-staking-reduction
    d=$p/i3928-profile-submit-vote
    python3 "$d/check.py" | diff -u "$d/offline.log" -
    for i in acquire store count; do
      f=$p/i3928-profile-$i
      diff <(grep -v 'store.rs ' "$f/offline.log") <(python3 "$f/check.py" | grep -v 'store.rs ')
    done
    cargo test --offline --locked --manifest-path src/node115-staking-projection/Cargo.toml
    make verify catalogue-check

## Evidence

Change types: non-ui
Test results: 15 Rust tests and make verify passed. Shared README.md stale in catalogue-check. Prior 588, 2310 and 595 cases replay unchanged except the historical store.rs digest (module declaration added).
Proof of change: profiles/vote/store/submit.rs now binds member and pending checks to Epochs::acquire, update_vote and submit_epoch. Previously callers supplied already selected mutable references.
Runtime logs: [VA bytes, traces and four controls](offline.log).

Interpret the 0x3f0e920 wrapper and 0x368b9d0 caller from the vote
and membership packets. Active epoch 77, submitted epoch 91. Follow
the four calls in i3928-profile-acquire without substituting the pair.
At 0x368c0fe and 0x368c187 RDI is the selected first set and RSI
addresses the copied member key. Both calls enter the complete FDE
[0x3cdf6b0,0x3cdfa94). For short rings 0x3cdf7f6 searches via
0x4552770 (see voter-search). At 0x3cdf93d a miss enters the
insertion path to 0x454ab30 with the returned index. A hit returns
AL=1 at 0x3cdfa3a without insertion. Both callers ignore AL.

## Implementation and comparison

Synthetic histories and unique keys. Q shows quorum epoch, I shows
the submitted key even for a duplicate, S indicates clone order and B
is buffer cleanup. After '=' are pending and wrapper success, then
after ':' the existence of epoch 91 and optional ordered voter suffixes
(common 31-byte prefix). Pending on an absent row is fixture residue.
The probe uses validator-epoch-ring lookup and admission, a sorted
vector for the first set and scripted quorum bits and clone records.
Quorum can therefore cross even on a duplicate in these control-flow
tests. No claim about actual weights follows. The interpreter models
allocation and insertion at 0x3f149eb, 0x3f18022 and 0x3cdfa28.
The last 15 cases inject 2199/2200/2201 count returns at 0x368c01e
on the target side when needed (count FDE separately tested in
i3928-profile-count). Rust counts matching pending rows in a real
owned tree, including inactive and nonmatching controls. It stops
on hit 2200, assuming a pure membership predicate and valid storage.

## Results and limitations

1071/1071 traces agree, 449 insertion calls and 65 accepted. Controls
detect duplicate insertion, pending still set during clone, an early
cap and a cleared default. No byte placement, masks, allocator fidelity,
tree voter insertion or gate requested. Next resolve the quorum
predicate at 0x36872c0 against active validator weights.
