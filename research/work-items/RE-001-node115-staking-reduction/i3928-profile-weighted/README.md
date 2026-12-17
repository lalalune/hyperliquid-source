# RE-008 #3928 staking vote submission with measured weights

Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
at 6763dc4328ea13795208b5958821f72becfe969e. MIT.
Does adding the submitted key actually cross quorum under the active history?

## Reproduce

Static offline replay from repository root. Only independent Rust runs.
Existing locks. Rustc opt-level 0 and 3, edition 2021 for projection and
2024 for probe, epoch ring and weight comparison. Versions and hashes
in offline.log.

    p=research/work-items/RE-001-node115-staking-reduction
    d=$p/i3928-profile-weighted
    python3 "$d/check.py" | diff -u "$d/offline.log" -
    f=$p/i3928-profile-quorum
    diff <(grep -v 'quorum.rs ' "$f/offline.log") <(python3 "$f/check.py" | grep -v 'quorum.rs ')
    for name in staking-projection staking-weight-comparison validator-epoch-ring; do
      cargo test --offline --locked --manifest-path src/node115-$name/Cargo.toml
    done
    make verify catalogue-check

## Evidence

Change types: non-ui
Test results: 15 + 5 + 9 Rust tests passed. make verify passed (7725 manifests, 54298 entries). catalogue-check failed with Stale catalogue: README.md. Shared file left untouched.
Proof of change: profiles/vote/store/quorum/weighted.rs joins active member keys to project_descriptor and the selected spans to the comparator. The probe binds lookup_epoch, admit, Epochs::submit, pair_quorum, ring_quorum and exceeds_threshold. Both quorum bits previously came from fixture scripts.
Runtime logs: [nine complete FDE disassemblies, traces and corruption controls](offline.log).

## Implementation and comparison

Reuse i3928-profile-submit-vote's static wrapper and insertion replay,
including its 1071 prior comparisons. Earlier 504 quorum traces still
match apart from the module declaration hash. Follow both #115 calls
into 0x36872c0 and its 0x36873a0 call to 0x36c7f70 with epoch 77.
Follow 0x4551810 for the epoch and 0x3bcb550 through 0x3dd9480
and 0x4351de0 for nested reduction, consistent with the independent
RE-005 bridge withdrawal-history-rollup finding. Each of seven
104-byte rows contains a wrapped 32-byte ring with two live values
and an unused 999. The first and subsequent reductions saturate.
The resulting 40-byte rows feed 0x422e0f0 via 0x36c82e4.
0x4351520 walks a real synthetic leaf via 0x37c9490 and searches
the materialized ring via 0x455abb0. Both folds check carry.
The strict product comparison uses high and low words.

Q reports active epoch and AL, I the inserted or repeated key, S
clone order and B cleanup. After '=' are pending and wrapper result,
then existence and ordered suffixes. In case 96 selected weight 2
of 3 fails, adding key 10 passes and clears pending for epoch 91.
Case 192 already passes before insertion and leaves pending set.
Cases 384 and 432 distinguish saturation from aggregate overflow.

## Results and limitations

550/550 cases at each level, 28 accepted. Includes absent voter
weights, duplicates, inactive rows and empty first sets. Controls
alter multiplier, saturation, total carry branch and weight offset.
The offset change was invisible in case 0 (both rejected) and is
detected in case 96. No byte match, mask, placement or gate requested.

The target-side replay supplies allocation, free, memcmp, first-set
collection into one leaf, and identity sort/dedup/rotation on already
sorted unique rows with zero rotation. The Rust probe uses logical
ordered keys and synthetic clone returns. No runtime, ABI, general
tree or unwind claim. Next trace 0x451d640 through 0x3dd9f10
to replace the selected-set collection assumption.
