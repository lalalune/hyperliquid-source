# RE-010 #3914 · Token lookup failure from the event recorder

Linux x86-64 l1-shared, node #115 only, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 504e51cc9ddaea02a126e6725826e4251cdb4758. Non-UI static comparison.

## Reproduce

From the root with Python 3.12, pyelftools 0.33 and the tool versions in
[offline.log](offline.log). Use empty build directories.

```sh
set -e
d=research/work-items/RE-005-node115-event-context-id/record-token-failure
for n in 1 2; do
  bash "$d/replay.sh" "work/i3914/failure-$n" > "/tmp/failure-$n.log"
  cmp "$d/offline.log" "/tmp/failure-$n.log"
done
```

## Evidence and results

The earlier record-callers proof stopped at the last GOT displacement.
Both fresh ThinLTO builds replay its full FDE and object-field comparison
against the saved raw log before decoding the terminal LEA and indirect
call at 0x51fbf5b, 0x51fc73d and 0x51fc8d8 (ELF VAs). All three share
Location 0x64768d8. Its relative pointer and length select l1/src/spot_meta.rs
at 119:33. The independent Meta::units lookup instead gives events.rs
at 85:71. Keep this concrete diagnostic mismatch.

Following R_X86_64_RELATIVE addends from 0x64df830 identifies the same
Option unwrap failure path through panic to panic_fmt as the local build.
Full FDEs at 0x1680c10 and 0x1680e60 match 17/25 and 14/18 bytes raw,
31/31 outside the three four-byte RIP displacements listed in the log.
All three fields resolve to the corresponding message or function slots.
The message matches 43/43 bytes. Changing each linked slot by one bit
breaks destination identity and changing the last message byte breaks equality.

No captured code or probe was executed. Existing foundation windows receive
no new credit. This identifies the MissingToken edge in ledger_record.rs
as a panic before send. It does not model panic unwinding, prove panic_fmt
body identity or close #3914. Next resolve the clock GOT edge on entry.
