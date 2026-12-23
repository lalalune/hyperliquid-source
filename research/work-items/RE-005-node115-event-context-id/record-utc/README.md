# RE-010 #3914 · UTC sample passed alongside the context record

Linux x86-64 l1-shared, node #115 only, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 9319e50821b5d8d5b26f1b6c508169f364e4d192. Non-UI static proof.

## Reproduce

From the repository root with rustc 1.95.0 (59807616e), GNU binutils 2.42,
Python 3.12.3, pyelftools 0.33 and Linux dependencies cached for clock.lock
(Chrono 0.4.41, clock feature, MIT/Apache-2.0). Only the disposable Cargo
probe depends on Chrono. Its manifest and build options are in replay.sh.
No captured program or linked probe runs.

```sh
set -e
d=research/work-items/RE-005-node115-event-context-id/record-utc
for i in 1 2; do
  bash "$d/replay.sh" "work/i3914/utc-final$i" > "/tmp/utc-final$i.log"
  cmp "$d/offline.log" "/tmp/utc-final$i.log"
done
```

## Evidence

The record-callers probe previously passed a black-box zero time. In the
scratch build the argument to send now comes directly from Utc::now.
Keep the recorded context time as three words. Changing that separate
field to DateTime too disturbed the third caller at offsets 262–317 and
319. With 256 dependency codegen units Utc::now was 264 bytes. With 16
and overflow checks enabled it is 261. These are build observations,
not proof of the original dependency version or source types.

[Raw output](offline.log) includes both sides, FDEs, relocation fields,
destinations and controls. All coordinates below are ELF VAs. Both builds
retain 1031/1031 bytes outside the 24 caller displacements, including
the event identifier calls and the three clock calls through 0x64e0990.
The shared slot resolves via RELATIVE to 0x1629690. Changing its linked
addend rejects the binding. Direct calls reach Timespec::now with clock
ID zero and sub_timespec with a zero epoch. The date conversion goes
through 0x64dfff0. Both ELFs import clock_gettime and __errno_location
at the slots used by Timespec::now.

| FDE start | Function | Raw equal / size | Equal outside object fields |
|---|---|---:|---:|
| 0x1629690 | Utc::now | 225/261 | 225/225 |
| 0x1628f50 | from_num_days_from_ce_opt | 338/378 | 338/338 |
| 0x5c84210 | sub_timespec | 184/198 | 178/178 |
| 0x5c842e0 | Timespec::now | 151/201 | 137/137 |

Only 40 four-byte PC32, PLT32 or GOTPCREL fields in the saved ThinLTO
objects are excluded here. This linked comparison uses its own compiler
fields independently of the catalogue census. YEAR_DELTAS (401 bytes),
YEAR_TO_FLAGS (400 bytes) and the 29-byte pre-epoch diagnostic match at
the resolved operands. Flipping each final data byte breaks equality.

## Limits

Existing assets and foundation windows only. No registration or gate
requested. Deeper cleanup, panic metadata, vtables, import implementations
and final layout remain open. The identifier still differs in size and
send remains a stand-in. Next compare the header, sampled time and record
handoff against the entry of 0x51ca4e0 before reconstructing sink behavior.
