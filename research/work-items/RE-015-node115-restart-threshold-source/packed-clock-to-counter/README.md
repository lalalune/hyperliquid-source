# RE-012 #3927 · node-runtime · elapsed input to the restart counter

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `7f21f18d2f99514a8d8d5c84635931ecb883bada`. This extends the parent
RE-015 source packet in `src/node115-restart-threshold` (unchanged Cargo.lock).
Previously the caller had to supply xmm1. ReadyInputs::from_stamps now
takes the two packed samples through to the existing Machine comparison.

## Reproduce

From repository root run
`bash research/work-items/RE-015-node115-restart-threshold-source/packed-clock-to-counter/replay.sh`.
See offline.log for versions, raw bytes, FDEs, relocations and outcomes.
Only the independent Rust and synthetic tests execute. GNU readelf and
objdump inspect the pinned ELF offline. Addresses below are image VAs.

## Evidence

In FDE 2aeaef0..2af0654, the selected path at 2aefea7 supplies F+110
to slot 64e0990 (1629690). At 2aeff29 the same slot receives rsp+3210.
The caller copies 8+4 saved bytes to rsp+3e0 and passes new then saved
to 64e0fc0 at 2aeff63. Its RELATIVE addend 162a290 resolves to the
catalogued Chrono signed_duration_since body. This binds that existing
foundation result to the restart consumer.

The complete 162a290..162a42b FDE shifts the first word arithmetically
by 13 and extracts bits 4..12. The two year reductions use signed
division by 400 and negative remainder correction. The cycle contributes
146097 days. Within it the year contributes 365 days per year plus
the byte indexed at 46bcaa. Only indices 0..399 are used. Zero within-cycle
day on either side branches to 162a41e (slot 64df848), represented as None.
The packed date names are inferred. No calendar validation is added.
At 162a34b the unsigned second comparison governs the extra second when
the earlier time of day has nanos at least a billion. Equal seconds skip
this correction. The signed nanos difference is divided by a billion,
borrowing on negative remainder. The result is RAX seconds, EDX remainder.

2aeff69 converts negative floor seconds with positive remainder into
a signed fraction. Division by 458d50 precedes addition. MAXSD clamps
negative intervals, then the infinity check against 459010 retains zero
on equality. Integer bounds make infinity unreachable and even a remainder
of 999999999 cannot reverse a negative interval. Rust short-circuits those
intervals. The store at F+128 precedes the strict JA against 600 at
459568. Equality increments F+b0, one nanosecond above resets it.

## Implementation and comparison

The independent Rust formula agrees with all 400 indexed bytes and
rejects each single low-bit mutation in the replay. The table-driven
oracle accumulates total nanoseconds in i128 (an initial i64 harness
overflowed across centuries). It compares both the duration pair and
elapsed bits on 64800/64800 cases per rustc optimization level 0 and 3.
Nine focused tests pass, including all 524287 adjacent year transitions,
both trap inputs, leap-second order, borrow and the counter boundary.
These are static expectations, with no captured execution.

## Results and limitations

No new byte window, mask, registration or gate requested. The helper
and table already have catalogue coverage. Clock acquisition, panic effects,
configuration, scheduler and whole ELF identity remain open. Next trace
the delay poll's ready and pending ownership paths.
