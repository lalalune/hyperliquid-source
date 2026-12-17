# RE-008 #3928 staking submission iterator ownership

Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
at 2bac554d43fd9c5913c02032a2233c39e035e6ff. How are the two submission
trees consumed before the caller writes the active epoch?

## Reproduce

From repository root on Linux x86-64. MIT, unchanged Cargo dependencies
and locks. Versions and source hashes in offline.log. The entry probe
invokes rustc --edition=2021 -O for library and driver. Native execution
is limited to reconstruction. Static replay uses synthetic arenas.

    d=research/work-items/RE-001-node115-staking-reduction/i3928-profile-drain
    python3 "$d/check.py" | diff -u "$d/offline.log" -
    for c in staking-projection validator-epoch-ring staking; do
      echo "$c"
      cargo test --offline --locked --manifest-path src/node115-$c/Cargo.toml 2>&1 | grep 'test result:'
    done
    make verify catalogue-check

## Evidence

Change types: non-ui
Test results: [100 tests passed](tests.log), make verify passed. Shared README.md stale in catalogue-check.
Proof of change: Replaced immediate exhaustion in the submission replay with both actual iterator bodies. Rust now exposes each returned position and release through Cleanup::visit.
Runtime logs: [FDE bytes, source hashes, comparisons and mutations](offline.log).

Correction to sibling profile-submit test totals at 8008bb260. The staking
suite summed to 74, giving 97 across the three crates. The newer tree adds
three owner_weights tests, bringing staking to 77. Prior logs preserved.

ELF VA calls 0x3f0ea36 and 0x3f0eac6 in profile-submit reach exact FDEs
[0x3911120,0x39114ca) and [0x3909ff0,0x390a332). The first stores
node, level and index at 0x39113c1, the second at 0x390a249.
The first parent pointer, incoming edge and occupancy are at +0x160,
+0x168 and +0x16a, the second at +0, +8 and +10 decimal. Edges begin
at +368 and +16 decimal. Ascending an exhausted child releases it before
yielding the separator. Final exhaustion releases the right spine.
Allocator calls use the slot 0x64df4a0 from profile-submit. Leaf sizes
are 368 and 16 bytes, internal sizes 464 and 112 respectively.

## Implementation and comparison

src/node115-staking-projection/src/profiles/drain.rs traverses the two
layouts with parent links, emitting I(node/level/index) and R(address/size).
Addresses are hex. Other trace fields follow profile-submit. The driver
composes consume_profiles, submit_epoch and Cleanup::visit. All 240
comparisons use the large candidate, 12 seeds, five first record shapes
(buffer, null, leaf, height one or two) and four second shapes (no buffer).
Leaf roots span zero to eleven items. No comparison masks. The initial
probe read the arena and records in reverse order, missing R60004fa00/96
on case zero. Corrected input framing. Changing either leaf size or
redirecting either index store independently breaks replay.

## Results and limitations

240/240 matched, 37,308 yielded positions and 4,855 submission releases
including buffers. Earlier 451, 560 and 588 comparisons replayed with
the updated profiles.rs module digest. Only normal full consumption
of valid trees is modeled. Local bounds guards do not establish target
behavior for malformed input. Record generation, notifications, allocator
internals, unwind and logging remain outside the comparison. No two-build
or compiled byte claim, gate or placement proposed. Next determine when
0x368b9d0 replaces the initial rejection sentinel at 0x368c33c.
