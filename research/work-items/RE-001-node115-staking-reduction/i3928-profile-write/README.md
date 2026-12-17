# RE-008 #3928 staking profile accumulator writes

Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
At 50de6f8eb1b9e15181d2fb1273689749d5d5761c the search replay stopped at
0x3710230. Independent MIT Rust profile_insert::insert in
src/node115-staking-projection now mutates the native header and leaf for
non-splitting inserts. Existing lockfile unchanged.

## Reproduce

From repository root. compare.py imports the adjacent i3928-profile-entry
replay for search bytes, synthetic inputs and memcmp handling. Versions and
hashes in offline.log. Only reconstructed Rust runs natively. Both rlib
and probe use rustc --edition=2021 -O with --extern for the probe.

    p=research/work-items/RE-001-node115-staking-reduction
    python3 "$p/i3928-profile-write/compare.py" | diff -u "$p/i3928-profile-write/offline.log" -
    python3 "$p/i3928-profile-entry/replay.py" | diff -u "$p/i3928-profile-entry/offline.log" -
    cargo test --locked --offline --manifest-path src/node115-staking-projection/Cargo.toml

## Evidence

Change types: non-ui
Test results: 13 Rust tests, prior search replay and write replay passed.
Proof of change: 924 return paths and 40 split boundary observations.
Runtime logs: [ELF VA exports, relocation records and raw comparison digest](offline.log).

Static interpreter from 0x3901070, including the whole 0x3710230..0x3710363
FDE on normal paths. For null root, substitute a fresh pointer at the 544-byte
allocation call. The helper clears parent +0x210, writes count +0x21a and
the first key, and sets header root and height (root publication precedes
key copy in target). For existing leaves the 0x351b730..0x351c1dd FDE
takes its non-full arm through 0x351b7d9 to 0x351c083. Model memmove at
0x351b795 as a snapshot copy. Both paths increment header+16, wrapping.
The insertion cursor returned to the search helper is unused.

## Implementation and comparison

Compare AL and all 8192 bytes including unmodified sentinels. The 897 prior
fixtures plus two poisoned fresh allocations (including synthetic length
overflow) and every slot for counts 1..10 give 674 inserts and 250
duplicates. For 40 full leaves only compare arrival at 0x351b7de and
unchanged memory. Code 2 is a local stop marker. Corrupting parent,
length and key destinations independently changes bytes. An initial edit
at 0x351b79c replaced 0x89 with itself and was discarded as a no-op.

## Results and limitations

Requires well-formed views and successful allocation. No allocation failure,
split continuation, transient write order, ABI, two-build, masks, compiled
identity, registration or gate claim. Next connect projection directly to
set construction and test the caller's duplicate assertion.
