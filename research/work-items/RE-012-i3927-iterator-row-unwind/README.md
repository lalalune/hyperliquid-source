# RE-012 · Two exits into the same row destructor

Node runtime #3927, rust-core model. Linux x86-64 hl-node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference checkout 85df34d5e887e8774f87802373a983454efc2588.
All addresses are ELF virtual addresses.

Does the iterator at 0x59d39b0 release the same row fields after an
exception as it does normally? The [wave 8 packet](../RE-012-i3927-node-runtime-first-party-logic-wave8/README.md)
already covers the prefix destructor at 0x5953470.

## Evidence

The iterator walks 296-byte rows. On its normal path, a positive word
at row+168 gives the capacity of 32-byte elements at the pointer held
at +176. The call at iterator+77 releases the prefix. The call-site
entry 4a 08 a7 01 00 at LSDA 0x3e1070 covers [74,82) and selects
the pad at +167. Its remaining-row loop calls 0x59538b0 at +191.

That 51-byte function has two exits to 0x5953470. The conditional
branch 0f 8e at +10 takes nonpositive sizes directly there. Positive
sizes reach an allocator call then an e9 jump at +46. Both exits have
PLT32 relocations, at +12 and +47. The unlinked conditional branch
points at +16 because the displacement field is zero. The verifier
checks the actual linked destination independently for both exits.

The [probe](probe.rs) also reproduces the 297-byte prefix outside
11 relocation fields. Its two 168-byte element cleanup paths both
reach 0x5b1e430. The prefix LSDA at 0x3da0a0 maps +96 to +183.
This corroborates the order without new prefix credit. The element
drop is opaque. Its original type and the trailing row fields remain
unknown. Next check which constructors populate the optional vector.

[Records](records.json) preserve two complete new FDEs. The iterator
matches 219/242 raw and 214/214 non-field bytes. The row matches
40/51 raw and 39/39 non-field bytes. Both qualify after relocation,
neither is raw equal. All ten fields have width four and addend -4.
Allocator references use 0x64df4a0 then 0x635de30 via RELATIVE.
Flipping one bit per byte separately fails comparison or edge checks.

## Reproduction

From repository root with pinned node and FDE index, Capstone 5.0.7 and
Rust 1.95.0 for x86_64-unknown-linux-gnu, run

    python3 research/work-items/RE-012-i3927-iterator-row-unwind/verify.py
    PYTHONPATH=tests python3 -m unittest test_iterator_row_unwind_115
    python3 tools/byte_window_overlaps.py
    make catalogue-check

The [replay](offline.log) builds with ThinLTO, O3, overflow checks and
one codegen unit. The model assumes valid active fields and one-time
consumption. Neither unlinked code nor the captured node is executed.
