# RE-008 #3928 — Can an active validator lack a change clock?

Base 14446d48a93ed3952ba47dfa780469a9e1fc1ef2.
Staking, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Independent Rust in src/node115-staking/src/validator_lifecycle.rs and
tests/supplied_cooldown.rs, existing locked crate, source in this commit.

## Reproduce

From repository root set d=research/work-items/RE-008-node115-staking-crate-map/missing-profile-time
and run `bash "$d/replay.sh"` and `bash "$d/control.sh"`.
Only reconstructed tests run. Versions, ELF VAs, FDEs and bytes in offline.log.

## Evidence

The 0x3c3d480 lifecycle FDE ORs supplied flags at 0x3c3e970
(see sibling supplied-cooldown for flag origins). Either field takes
0x3c3eb24, passing state+0x288 to 0x3ceaf10. The complete lookup FDE
includes the empty-root path 0x3ceaf3a → 0x3ceb023 returning zero.
The other representation addresses 48-byte entries at value offset 20
on a hit (0x3ceb011). A null result at 0x3c3eb40 jumps to 0x3c3f063,
loading 0x155 and storing it at [r12] via 0x3c3f087. Only non-null
results load value+12 and call the duration helper. Success at 0x3c3ec62
rejoins the metadata path at 0x3c3e981.

## Implementation and comparison

Model absent imported rows as sparse exceptions to inline timestamps.
Registration supplies both timestamps (sibling registration-clock).
Removal drops the exception with the model record. Import reachability
and native removal of inconsistent records remain unproven.
With only the new state field and test, the replay cargo command plus
`--test supplied_cooldown missing_time_row` accepted the signer change
(before.log). Now 64 tests pass including metadata bypass, validation
precedence, repeated IP, global precedence, atomic rejection and re-entry.
Disabling the guard in a scratch copy restores the failure (control.log).
No compiled comparison, masks, helper closure or gate claimed.
Next resolve fractional durations from 0x15ed960.
