# RE-008 #3928 staking epoch caller output and profile handoff

Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
on bd75a0ffd4b172f028afa2cc44395c2ab870f914. Which bytes survive a
miss, an empty epoch, a populated epoch or a duplicate assertion?

## Reproduce

Run at repository root using versions and hashes in offline.log (first
lib.rs is projection, second is epoch). MIT Rust, no dependency or lock
changes. Only reconstructed code executes natively. chain.py builds each
library and links probe.rs using rustc -O, edition 2021 for projection,
2024 otherwise. Uses sibling cascade static call model and epoch-lookup
fixtures with legal ring heads. No live inputs.

    p=research/work-items/RE-001-node115-staking-reduction
    d=$p/i3928-profile-output
    python3 "$d/chain.py" | diff -u "$d/offline.log" -
    python3 "$p/i3928-epoch-lookup/replay.py"
    python3 "$p/i3928-profile-cascade/chain.py"
    for c in validator-epoch-ring staking-projection staking; do
      cargo test --offline --locked --manifest-path src/node115-$c/Cargo.toml
    done
    make verify catalogue-check

## Evidence

Change types: non-ui
Test results: 8 epoch, 15 projection and 68 staking tests passed. Earlier lookup and cascade replays differ only in source hashes. make verify catalogue-check passed after upstream synchronization.
Proof of change: Previously the probe supplied a constant success tag and normalized null height. Now 451/451 unmasked comparisons cover output, stop and arena.
Runtime logs: [FDE bytes, source hashes, raw outputs, stream digest and controls](offline.log).

ELF VA FDE [0x36c7b30,0x36c7f6d). At 0x36c7c0e miss stores
155 and zeros only the qword at +8. Hit initializes stack +0x58 and
+0x68 at 0x36c7c34 but leaves +0x60 unspecified until first allocation.
Entry RSP minus 0x158 accounts for six pushes and frame allocation.
At 0x36c7f04..0x36c7f20 success writes length, root and height, query
and tag 418. At 0x36c7f35 duplicate stops before publishing any field.

## Implementation and comparison

src/node115-validator-epoch-ring/src/lib.rs adds EpochLookup::write_profiles.
The callback passes the actual selected descriptor into profile_build::build_in
in probe.rs, propagating failure before publication. Synthetic prior stack
contents vary by case. They have no assigned meaning. Compare all 40 bytes
initialized to cd and 12288 arena bytes initialized to a5 on every case.
Real interpreted paths include lookup, member traversal, reductions, profile
search, insertion and internal split. See sibling cascade for allocator,
copy and compare substitutes. No timing or native execution claim.

219 misses, 217 successes and 15 assertions. Case 0 copies synthetic height,
case 1 preserves miss tail, case 6 builds one member, case 8 asserts, case
39 reaches height two. Redirecting miss zero, query destination or header
source independently changes results. No timeouts.

## Results and limitations

No machine-code identity, two-build equivalence, panic cleanup, allocation
failure or gate claimed. Next trace the consuming caller's handling of
tags 155 and 418 and ownership of the returned set.
