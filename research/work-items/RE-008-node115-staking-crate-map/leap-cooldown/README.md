# RE-008 #3928 | How does a leap second affect staking cooldowns?

Staking, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 2ea8fec75270dfaff31e1f3c5d36ce1ea4152105 plus this commit.
Independent Rust in src/node115-staking/src/{jailing,validator_lifecycle}.rs
and tests/supplied_cooldown.rs. No new crate dependencies.

## Reproduce

From the repository root run

    d=research/work-items/RE-008-node115-staking-crate-map/leap-cooldown
    bash "$d/replay.sh"
    (cd "$d" && sha256sum -c MANIFEST.sha256)

Only offline Rust and vendored Chrono 0.4.38 with num-traits 0.2.19 run.
offline.log records versions, ELF VAs, FDEs, RELATIVE records, raw excerpts,
input hashes and results. before.log used the same Cargo command with
--test supplied_cooldown leap_second on base with just the added tests.

## Evidence and implementation

Manual unjail loads 300.0 at 0x458f40 and calls via 0x64e7e88 at
0x3c3ce4d. Both profile clocks use that slot at 0x3c3eb71 and
0x3c3ebe4. The wrapper caps duration at signed max nanoseconds and
calls through 0x64e0f78 with quotient and remainder. At 0x162a9c9
extended nanos enter a separate path. For nonnegative durations,
positive seconds branch to 0x162aa0c. Zero seconds and a fraction
strictly below two billion minus starting nanos preserve the extended
second via 0x162a9fd. Otherwise subtract one billion before ordinary
carry and day rollover. Only failed date addition selects the maximum.

With 1.5 billion initial nanos at second 86399, +0.25 stays there at
1.75 billion, +0.5 reaches midnight and +300 reaches second 299 with
500 million nanos. Previously profile changes carried immediately and
manual unjail retained the extended fraction after rollover. Both
equality tests failed. The shared deadline now passes 68 staking tests
including early rejection with preserved state and equality acceptance.
600/600 extracted Rust results match the vendored date API including
maximum dates, saturation and leap boundaries. Changing the strict
threshold to inclusive fails at exactly two billion.

## Limits

Valid CE day projection with extended fractions at minute end assumed.
No assertion of chain reachability, packed date decoding, byte match,
runtime equivalence or gate change. Next compare the entire 0x3d66200
wrapper with rustc using the packed date representation.
