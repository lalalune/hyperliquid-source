# RE-012 #3927 · Restart counter, timer and message lifetime

Node-runtime, Linux x86-64 #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Working and reference revision 6401c558afc222afcbe4e1811b7871c34b2c8f8e.
Previously the [threshold machine](../README.md) delegated every wait to
a port and excluded unwind. The [delay future](../../RE-015-node115-restart-delay-timer/restart-poll-ownership/README.md)
accepted an already updated counter. Now restart_after_receive joins both
and owns the release effect until its selected cleanup point.

## Reproduce

From project root run
`bash research/work-items/RE-015-node115-restart-threshold-source/counter-to-timer/replay.sh`.
[offline.log](offline.log) retains Linux tool versions, source and lock
hashes, ELF bytes, relocations and default dev/release Cargo test results.
Use Python with assertions enabled. Only reconstructed Rust runs.
The earlier packed-clock-to-counter/replay.sh also passed 64800/64800
cases each at opt levels 0 and 3 with the changed threshold source.

## Evidence

All addresses are image VAs. Selected ranges within FDE
0x2aeaef0..0x2af0654 show the following chain.

* At 0x2aeffc2 the strict above branch bypasses the saturating increment.
  The updated +0xb0 value feeds the exponent clamp at 0x2af0004.
  The independent +0xb8 increment feeds the threshold comparison.
  The capped delay stored at +0x130 goes to +0x150 before 0x2af017d.
* At 0x2af010c the message becomes live. Unsigned below at 0x2af0128
  retains it. Otherwise the caller clears +0x11e, checks capacity +0x138,
  releases if allocated and resets +0xb8 before entering the wait.
* The ready block at 0x2af01d8 and the wait landing at 0x2af04dc both
  test liveness and capacity. On unwind 0x2af04e2 first drops the delay.
  All three message calls read +0x140 and reach slot 0x64df4a0 relocated
  to 0x635de30. The prior delay packet checks the LSDA and resume edges.

## Implementation and comparison

The local Cargo dependency from node115-restart-delay to
node115-restart-threshold shares Counters::begin_wait with Machine.
This represents the observed data flow, without claiming original crate
boundaries. The Rust guard consumes the non-panicking release callback
at most once. Timer construction and polling remain caller supplied.
The pure delay calculation occurs at wait entry using saved inputs,
whereas native calculation precedes formatting and configuration.

`tests/restart.rs` in the delay crate exercises 12 combinations of threshold,
allocation and ready versus resumed poll panic, plus the strict 600-second
boundary and saturated counters. The timer sees 7 seconds from old count 2,
29 at saturation and no construction after reset. The event assertions
check release order before and after dropping the future. Both crates
pass 9 tests each per profile. Seven branch checks reject all 112
single-bit changes. No masks or compiled identity claim, new registration
or gate. Formatting, configuration failure, allocator internals, enclosing
cancellation, vtables and whole ELF remain open. Next trace the separate
+0x11f cleanup following 0x2af0529 against the normal path.
