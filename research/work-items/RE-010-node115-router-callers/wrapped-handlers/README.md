# RE-010 #3924 wrapped preflight to local handlers

Action-dispatch. Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Initial tree 0b52d531dcb552a3fa835eca1c6246be3f2675f0. Static offline analysis.

## Replay from repository root

~~~sh
p=research/work-items/RE-010-node115-router-callers/wrapped-handlers
python3 -B "$p/replay.py" | diff - "$p/static.log"
python3 -B "$p/../verify.py" | diff - "$p/caller.log"
python3 -B "$p/../preflight-delay/replay.py" | diff - "$p/../preflight-delay/static.log"
cargo +1.95.0 test --offline --locked --manifest-path src/action-dispatch/Cargo.toml --test preflight_delay --test callers --test handler_admission --test stream_handlers --test replies --test wrapped_handlers
sha256sum -c "$p/inputs.sha256"
(cd "$p" && sha256sum -c MANIFEST.sha256)
~~~

Python 3.12.3 and Capstone 5.0.7. The replay scripts regenerate detached
text fixtures. Older input lists describe historical versions. The local
list records current Rust inputs after replay. Rust log retains test
output without dependency build warnings.

## Observations in linked ELF VAs

The parent caller trace identifies preflight +0x74 as the indexed owner
or original on miss. 0x3bece1c..0x3bece4c sends that field and the clock
to the update call. Timing uses the separate exchange settings snapshot.
The previous packet ends at the product. Here replay.py starts at
0x3becf7a with that register and the two spilled request words. It skips
the collection calls at 0x3bed01c and 0x3bed024 whose entry result is
saved for later insertion. It follows the three relocated time helpers
in static.log through duration rounding, saturated nanoseconds, day carry
and calendar overflow. The interpreter lacks variable SHLD at 0x15eda7e.
The local step checks the shift and following XOR bytes before applying
the shift. XOR replaces flags. No native code is executed.

A zero product returns tag 15 without checking a deadline. Positive
products enter the adjusted clock path even when rounding to zero ns.
On calendar failure 0x3bed195 selects the three words at 0x4679d0.
Nonzero first word enables the unsigned deadline check. The comparison
at 0x3bed25c admits equality to 0x3bed271. Earlier deadlines produce
error 0xd0 under tag 16. Two branch mutations change the decisions.
Cases.txt columns give input clock triple, seconds, presence and deadline,
decision, then the adjusted triple where computed. All 360 cases compare
against the Rust path including midnight, maximum date and 1e10 seconds.

## Joined result and limits

Previously wrapped required a caller-supplied decision and router.
wrapped_handled now runs the timing projection after an update hook,
then uses the same admission state, handler clock and order configuration.
The integration test uses an alias distinct from the override. A zero
scale schedules for the original key. Expiry charges four units there
at the unadjusted clock. Equality defers with the original action intact.
Context skips the update and reaches handler rejection 0x11b without
advancing the dispatch count. These are joined source checks. The
446-case parent replay stops at the router and rejects 19 corruptions.

Assumes valid ordinary block clocks and nonnegative finite products
representable by Duration. No unwind or leap-second claims. Collection
allocation, update internals, pending insertion and tag 13 construction
remain open. No two-build comparison, normalization, byte registration,
whole-body equivalence or progress gate. Next trace insertion and its
two saturating counters through the deferred reply.
