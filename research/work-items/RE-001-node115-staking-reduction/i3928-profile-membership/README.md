# RE-008 #3928 staking vote admission

Linux x86-64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
on bbaea80fe95dfca4e9d5d8725771904afb5b3c37. Which active snapshot
and member misses reach insertion?

## Reproduce

From root on Linux x86-64 with the logged toolchain. MIT, existing locks.
check.py uses rustc -O with editions 2024 (epoch and probe) and 2021
(projection), GNU readelf -Wr and the static sibling vote interpreter.
No native execution of captured code.

    r=research/work-items/RE-001-node115-staking-reduction
    a=$r/i3928-profile-membership
    python3 "$a/check.py" | diff -u "$a/offline.log" -
    python3 "$r/i3928-profile-output/chain.py" | tail -n+9 | diff -u <(tail -n+9 "$r/i3928-profile-output/offline.log") -
    for c in staking-projection validator-epoch-ring staking; do
      cargo test --offline --locked --manifest-path src/node115-$c/Cargo.toml
    done
    make verify catalogue-check

## Evidence

Change types: non-ui
Test results: 15/9/80 Rust tests and make verify passed. catalogue-check failed on stale shared README.md.
Proof of change: EpochLookup::admit in src/node115-validator-epoch-ring/src/membership.rs replaces unconditional admission in the integrated vote probe.
Runtime logs: [Raw ELF VA disassembly, compiler input hashes and comparison traces](offline.log).

The #115 caller reads history+88 at 0x368ba5d (77 in fixtures, distinct
from submitted 91). Outer ring lookup at 0x368bc3d uses 56-byte slots
and selects the descriptor at +8. The tree compares epochs from +0x218
and selects 48-byte descriptors from the node start. Missing epoch
reports word 155 at 0x368babc. The inner ring call at 0x368bc99
compares 32-byte keys in 104-byte slots, branching away on nonzero RAX.
The inner tree reads length at +0x482 and children at +0x488, comparing
the query first via memcmp. Only equality continues to 0x368bca7.

## Implementation and comparison

check.py verifies complete existing compiled bodies against ELF FDEs
[0x4551810,0x455192b) and [0x4559a60,0x4559c27), 283 and 455 bytes
raw equal from the two foundation map-search records. No masks or new
placement credit. These are collection searches. The new Rust projects
membership only, without reproducing probe order or insertion index.
The probe connects lookup_epoch, admit, update_vote and submit_epoch.
The static model interprets both search functions, models the imported
memcmp result and records the diagnostic as E155. Only after membership
does it jump from 0x368bca7 to 0x368c0b9 with synthetic selected storage.
Other call boundaries and trace notation follow i3928-profile-vote.

## Results and limitations

843/843 agree, 276 inserts and 138 acceptances. Cases include all eight
member ring heads with a stale key, both epoch layouts, tree separators
and children, empty views, missing epochs, and single-byte key changes.
Flipping either membership branch or the diagnostic byte changes traces.
The Rust test separately rejects malformed local views. The previous
451 output cases replayed unchanged below the eight metadata lines.
Current module hashes appear in this log. Historical inputs preserved.
No new byte comparison of first-party compiler output or gate requested.
Next trace store lookup and duplicate handling from 0x368bca7 to
0x368c02f. Entry allocation, quorum internals and unwind remain open.
