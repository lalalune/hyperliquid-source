# RE-008 #3928 staking | Separate registration and profile change times

Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
Base c7b6f545b4bdaf562887c67b52b3a08e82095cc4 plus this diff.

## Evidence

Change types: non-ui
Test results: offline.log includes 61 passing offline Rust tests, versions,
ELF VAs, selected raw instructions, FDEs and relative call slots.
Proof of change: before.log runs the new registration_does test on base
with only that test appended. The first edit failed with 0x135. Now the
first edit succeeds and the repeat fails atomically. Shifting the epoch
one day fails the stored value check in control.log.
Runtime logs: static inspection and synthetic Rust inputs only. No capture ran.

From repository root with the locked staking crate and Python 3

    q=research/work-items/RE-008-node115-staking-crate-map/registration-clock
    bash "$q/replay.sh"
    bash "$q/control.sh"
    (cd "$q" && sha256sum -c MANIFEST.sha256)

## Observed data flow and interpretation

0x2c77a3c calls through 0x64e7f10. Registration saves rcx in rbp and
copies its 12 bytes to stack +1d0 at 0x3c3d9aa. The next 12 bytes
receive immediate words [0xf6401a,0,0]. In compact insertion at
0x3c3ee0f the 20-byte key precedes the value copied to +f4 and +100
for 0x454a910. Both insertion and lookup use 0x4555050 at state +288.
0x3ceaff7..0x3ceb021 returns base + 48 * wrapped_index + 20 on hit.
Thus 0x3c3eb46 reads the second triple for addition via 0x64e7e88.
0x3c3ec32 updates only that triple and the global clock on acceptance.
Offsets are hexadecimal.

Using the packed date interpretation supported by 0x3673a38..0x3673ae7
and RE-014-packed-millis-115, the immediate decodes to year 1970,
ordinal 1. Rust models major as a consecutive CE day (719163 here).
RegisteredValidator now requires registered_at. Existing cooldown fixtures
use post-epoch times and explicit preceding changes or seeded history.
The constant participates in arithmetic even when no edit has occurred.

Compact insertion, valid dates, whole-second short durations and an
unrestrictive global clock assumed. Tree internals, duration saturation,
missing rows and exact compiled identity are open. No masks or gate claim.
Next check the duration cap and fallback in 0x3d66200.
