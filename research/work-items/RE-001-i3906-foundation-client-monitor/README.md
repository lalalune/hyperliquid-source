# RE-001 #3906 · Production client restart decisions

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All addresses are ELF virtual addresses before ASLR. Base 77e6132c5b1,
rechecked at 41ba0f1e754, integrated with 2c6e9222e13. The issue left by the
[hour check](../RE-001-node115-foundation-production/client-hour/) is
which value the loop compares at +0x68 and when it selects argument 3
instead of testing file age.

## Observed in the node

[Selected instructions](target.tsv) include the bytes and operands from
three complete FDE decodes. Capstone 5.0.7 uses detailed x86-64 Intel
syntax. The replay checks ranges, constants, call sites and branch destinations.
The clock imports in [offline.log](offline.log) come from the ELF's dynamic relocations.

* In 0x1564b30 (2,085 bytes), 0x1565096 loads a pair of binary64 values
  from 0x450e80, both 1,000,000. The next store writes +0x68 and +0x70.
  The builder sets +0xa8 to 1, +0xa9 and +0x78 to zero.
* At 0x1565460 (2,533 bytes) ESI goes into EBP. Calls at 0x156552b,
  0x1565566 and 0x15655af go through 0x64e0990 to 0x1629690. A different
  date at +0x9c clears +0x78 at 0x1565544. For the enabled entry the
  comparison at 0x1565630 takes `jbe` to 0x1565736 to store +0x70
  when the limit is less than or equal to the computed interval. Otherwise
  the add at 0x156563a uses 0.1 from 0x4593e0 before storing +0x68.
  After decrementing the low argument byte at 0x15658d0, only values
  below 2 at 0x1565b48 increment +0x78. On wrap the conditional move
  keeps all bits set.
* At 0x1565f40 (6,334 bytes), the first pass checks tag 2 at +0x80 and
  advances 0xb0 bytes per entry. The four calls to 0x1565460 are
  0x1565f92 (0), 0x1566f0a (3), 0x1566fad (2) and 0x156703c (1).
  The first elapsed calculation uses 0x1566094. After conversion of the
  signed fraction and a lower clamp to zero, `66 41 0f 2e 4c 24 68` at
  0x156643a compares against +0x68. The following `0f 86 d5 01 00 00`
  sends equality or below to 0x156661c. The other path reads the clock
  again at 0x156649c and requests 3 without reaching the watch callback.
* The second path reads the clock at 0x1566621. The skip at 0x1566866
  precedes the callback at 0x1566881. A further read at 0x1566954
  feeds the grace comparison at 0x1566dcd. The call at 0x1566de0 goes
  through 0x64e1250 to 0x1567c10. Tag 1 branches to the reason 2 path.
  The indirect drop at 0x1566fb9 follows the restart. An age strictly
  above the threshold branches at 0x1566e03 to the reason 1 path.
  Both empty and completed passes request a ten-second sleep through
  0x64e11e8 at 0x1566005 and 0x156714a.

## Interpretation and limits

[ClientMonitor](../../../src/node115-base/src/client_monitor.rs) models the
single scaled production watch. It uses the [matched start body](../RE-001-i3906-foundation-dec24-wave24/)
to distinguish the saved UTC start, date selecting next midnight and
sample subtracted from midnight. The elapsed delay must be strictly
exceeded even in minute zero. Otherwise the [existing age rules](../RE-001-node115-foundation-production/client-age/)
apply outside minute zero. A successful restart on a different UTC date
clears the counter before stale data or a read failure increments it.
The model accepts representable UTC dates with a next day. Process effects,
filesystem access, logging, failed starts and clock errors are outside it.

The compiler experiment reuses the MIT harnesses at 3486eda73d3 and
10873e821f7. [build.sh](build.sh) shows all staging changes. It compiles
[monitor.rs](monitor.rs) twice with locked offline Rust 1.95.0 release
ThinLTO, four base units and 16 root units, saving objects without a real
link. The old enum labels are positional. Message formatting, discarded
calendar work and normalization for other watch types remain hypotheses.

[Raw objects by symbol and unwind fields](records.json) and
[comparison](comparison.json) retain the negative results. Code
comparison skips only the four bytes at each listed ELF relocation.
No CFI or exception bytes are masked. Both starts reproduce the prior
2,533 bytes before placement, with 105 fields and all six unwind fields
equal to the target under the existing comparison. Binding the error
through the restart gives four direct calls with arguments 0, 3, 2, 1.
The wildcard control combines 2 and 1 at one call through BL. Both
loops have 6,351 bytes, with 185 and 183 relocation fields respectively.
The first unmasked difference is +0x11. The FDE range and LSDA differ.
This does not establish original syntax, helper identity, complete data
placement or loop equality. No new match, unwind verdict or gate is credited.
Next compare the stack slots and cleanup edges around the expiry message
and watch iterator against the four-call probe.

## Evidence

Change types: non-ui

Test results: See [offline.log](offline.log) for the tested revision,
commands, tool versions, replay, Rust and Python checks and repository
verification failure. The dispatch controls change the delay load and
store, branch senses, clock slot and reason byte. The object controls
change the body, addend, frame and field list.

Proof of change: The prior production age predicate required elapsed time
and a count from its caller. The new state tracks the date, delay, restart
reasons and order of UTC samples. [Boundary tests](../../../src/node115-base/tests/client_monitor.rs)
exercise nanoseconds around midnight, rollbacks and same-day escalation.

Runtime logs: [Offline checks and comparisons](offline.log). No captured
binary or process probe was run.
