# RE-008 #3928 staking profile equality and active epoch handoff

Linux x86-64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
at 662a2878866456dd0d30bd5375fcb6f50a499665. What happens to status,
ownership and state after returning a profile set?

## Reproduce

Repository root on Linux x86-64. MIT, unchanged dependencies and locks.
Versions and input hashes in offline.log. Only reconstructed Rust runs
natively. The sibling entry probe builds the projection and consumer probe
with rustc -O --edition=2021. See profile-output for the preceding build.

    p=research/work-items/RE-001-node115-staking-reduction
    d=$p/i3928-profile-consume
    python3 "$d/check.py" | diff -u "$d/offline.log" -
    python3 "$p/i3928-profile-release/check.py"
    for c in staking-projection validator-epoch-ring staking; do
      cargo test --offline --locked --manifest-path src/node115-$c/Cargo.toml
    done
    make verify catalogue-check

## Evidence

Change types: non-ui
Test results: 15 projection, 8 epoch and 70 staking tests passed. make verify passed. catalogue-check failed on unrelated stale README.md.
Proof of change: Previously no reconstructed caller after the profile output. Now 560/560 traces match including 218 submissions and 212 updates.
Runtime logs: [FDE bytes, relocations, source hashes, traces and controls](offline.log).

ELF VA FDE [0x44d7f10,0x44d83e2). Slot 0x64e8fa8 resolves
to 0x36c7b30 at call 0x44d8005. Start static interpretation at
0x44d800b with prior successful checks assumed. Stop at 0x44d832c.
418 enters comparison at 0x44d8045. FDE [0x392b930,0x392be20)
checks length then iterates in order, comparing a qword at 0x392bd2d
and two 20-byte fields ending in mask checks at 0x392bd61 and
0x392bd9f. The temporary set is destroyed at 0x44d805c before the
epoch and equality gate. Mismatch selects 55. A miss carries 155
without a temporary set. The candidate is destroyed at 0x44d8327.

Unsigned newer epochs alone reach 0x44d80c1. Exactly RAX=1 permits
the +0x58 store at 0x44d80da on the path with zero global flag.
The second helper observes the new epoch. Other ordinary returns
still produce status 418. Callback names describe inferred roles.

## Implementation and comparison

profiles/consume.rs compares independent tree cursors and connects both
visit_releases paths. check.py rechecks the 451 profile-output comparisons,
uses all 436 returning outputs and relocates a separate candidate. Misses
use the large candidate to exercise cleanup. Additional cases cross six
active epochs with four responses, vary epoch and length, rotate the
separator of a 12-key tree in both directions and flip each byte of a
leaf and root key. The epoch-only mismatch is a synthetic negative control.
Replaying profile-release changes only the profiles.rs digest, recorded here.

D records node address (hex) and size (decimal), S epoch and prefixed
payload, N epoch. The suffix gives status and final active epoch. No
masking of those observations. Interpreter hooks supply the two helper
returns (empty second result) and observe allocator arguments per sibling
release packet. Changing status 55, the helper return check or the first
SIMD comparison mask independently breaks agreement.

## Results and limitations

243 successes, 219 misses and 98 mismatches. No timeouts. Excludes
earlier checks, error payload bytes, nonzero global flag, helper internals,
unwind and allocator behavior. No two-build or machine-code identity claim,
gate or placement requested. Next trace the conditions returning 1 from
0x3f0e920 and its state writes before the active epoch publication.
