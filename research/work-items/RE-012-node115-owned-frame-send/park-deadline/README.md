# RE-012 #3911 | Select the TCP driver wait and resample after I/O

Transport, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base bcca64a37cc461e1e7883bc8abe25cadd3b299e7.
Independent Rust in src/node115-owned-frame-send/lib.rs and tests/park_deadline.rs.
Cargo.lock unchanged.

## Reproduce

From root run bash research/work-items/RE-012-node115-owned-frame-send/park-deadline/run.sh
with Rust 1.95.0, GNU readelf, Python and Capstone. Versions, source
and input hashes in tests.log and static.log. The offline script rebuilds
dev and release, runs strict Clippy, allocator probes and earlier comparisons.
before.log records cargo +1.95.0 test --offline --locked --manifest-path
src/node115-owned-frame-send/Cargo.toml --test park_deadline on base plus
the new test. Baseline make verify passed. make catalogue-check found
stale shared README.md.

## Observation and inference

static.log decodes the complete 0x5cfdd00..0x5cfe0e9 FDE (ELF VA,
file offset VA minus 4096). The call at 0x5cfdd56 returns a tag and
tick at stack +40 and +64. ADC reserves zero for absence at driver +120.
The deadline calculation uses original RBX. Only presence samples the
clock before parking. At 0x5cfdde0 the wide milliseconds calculation
floors fractional milliseconds and clamps at 2^64-3. Nonzero difference
tag forces zero elapsed. SUB and CMOVB saturate overdue ticks. Zero goes
directly to a zero wait. Otherwise compare seconds then nanos against the
optional caller bound. Without a timer the bound passes through unchanged.
0x5cfdfdb calls turn before signal and the post-I/O hook. The second
time conversion feeds RSI on the tail jump to 0x5ceaa20.

## Comparison and limits

560/560 rows (280 tuples twice) agree on cache, sample count, selected
duration, epoll milliseconds and final tick. Six immediate corruptions
lower agreement. 37 tests per profile including distinct clock samples,
signal drain and fatal short circuit. park_timer accepts an injected
park_io continuation and elapsed results from the clock difference.
Assumes initialized uncontended I/O driver. Excludes the alternate parker,
hook internals, native lock, clock and timer processing. No captured
execution, compiled comparison, normalization, new registration or gate.
Existing node115-tokio-timer-5cfdd00 is dependency evidence. Next derive
the wheel tick from occupancy at 0x5cf6390.
