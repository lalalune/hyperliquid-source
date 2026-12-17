# RE-008 #3928 staking vote crossing

Linux x86-64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
on 7a32e4504ae499fef7ffadd9ec3fd64f9f1b6999. When does a submission
replace rejection after entry selection?

## Reproduce

From root, MIT Rust, existing locks. Tool versions and source hashes in log.
Sibling entry probe builds library and driver with rustc --edition=2021 -O.
Only reconstructed code runs natively. Synthetic storage, static ELF analysis.

    r=research/work-items/RE-001-node115-staking-reduction
    d=$r/i3928-profile-vote
    python3 "$d/check.py" | diff -u "$d/offline.log" -
    python3 "$r/i3928-profile-drain/check.py" | tail -n+3 | diff -u <(tail -n+3 "$r/i3928-profile-drain/offline.log") -
    for c in staking-projection validator-epoch-ring staking; do
      cargo test --offline --locked --manifest-path src/node115-$c/Cargo.toml
    done
    make verify catalogue-check

## Evidence

Change types: non-ui
Test results: 15/8/80 Rust tests and make verify passed. catalogue-check failed on stale shared README.md.
Proof of change: profiles/vote.rs derives submission from pending state, ordered vote operations and both clone results. Previously the wrapper took two arbitrary records.
Runtime logs: [ELF VA bytes, toolchain, traces and controls](offline.log).

0x3f0e952 calls FDE [0x368b9d0,0x368c5ab). Only prefix 1 supplies
a key, consumed once (0x368bacd sets the next selector to zero and
the fallback byte at rsp+15 stays zero). Thus the old result at
0x368c37b is the initial rejection on this path. At 0x368c0b9 a clear
entry byte skips both checks but still inserts at 0x368c187. Otherwise
0x368c0cb tests before insertion, 0x368c114 only after a false result.
A crossing clears +32 before either clone. See also the digest quorum
votes packet for the interpretation of 0x36872c0's call to 0x36c7f70.
Both clones precede the first-tag rejection check at 0x368c2fc.
Nonempty null roots diverge at 0x368c544/553. Empty trees ignore height.

## Implementation and comparison

The static replay jumps from 0x368bb78 to selected entry 0x368c0b9.
Q gives the active epoch supplied by history, I the inserted key,
S/T the sequence/tree clone position and tree arguments, B/D wrapper
cleanup arguments and =pending/status the observed end (2 for divergence).
Quorum, insertion, clone and iterator results are hooks. Inputs span two
pending values, four predicate scripts, six first and four second shapes
and four prefixes. No claim that all hook results occur in valid state.
Only meaningful fields compared, excluding unused return and height bytes.
Previous drain replay matched all 240 traces after excluding its first two
metadata lines for the new profiles.rs declaration. Historical logs retained.

## Results and limitations

768/768 traces matched including 12 accepted. Prefix and precheck mutations
change traces. Keeping pending set trips the clone invariant. Entry selection,
membership, quorum internals, ownership on divergence, large store maintenance,
unwind and compiler byte identity remain open. No placement or gate requested.
Next trace active epoch and member lookup before 0x368bca7.
