# RE-001 · Two outer releases, two different nested extents

Foundation #3906, rust-alloc. Linux x86-64 hl-node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference revision 6d14818757521dae866a98111cef91987d2bd086.
All addresses are ELF VAs. The [unit split](../RE-002-node115-alloc-p03-unit-splits/records.json)
and [ring row](../RE-002-node115-alloc-ring-row-units/records.json)
records identify the two outer destinations. How far does a single
paired-field model reproduce both paths?

## Evidence

| Outer VA | Capacity multiplier | Loop VA | Inner stride | Loop source / target bytes |
|---|---|---|---|---|
| 0x3d86bd0 | 40 | 0x3da5ac0 | 648 | 296 / 361 |
| 0x3d890c0 | 32 | 0x3da6cd0 | 632 | 309 / 358 |

Only the two complete outer FDEs qualify. Their 76 bytes have 62 raw
matches and 60/60 equal non-field bytes. The direct calls at +4 use
PLT32 fields at +5. The indirect tail jumps use GOTPCREL at +34 and
+30 respectively. Each field has width four and addend -4. The slot
0x64df4a0 resolves through RELATIVE to 0x635de30. A single-bit change
at each position fails the comparison or destination check.

Both loops load R13 from that same allocator slot and use five indirect
call sites. Relative to the inner cursor at entry+480, the capacity loads
occur at -296, -392, -8 and -104. The second and fourth releases have
tag checks against 2 at -432 and -144. Four shifts by five scale the
capacities. The final multiply uses 0x288 or 0x278 for the containing
allocation. These observations motivated the explicit drop order in
the [probe](probe.rs).

The Cow model folds four guards to signed JLE. Each target separately
compares against 2^63 and tests zero. For example 2^63+1 would take
different paths. Whether that value can occur remains unknown. Both
complete loop pairs are extent mismatches with no shared relocation
mask or aligned credit. The [records](records.json) retain object fields
for inspection. Trace the constructors next to bound valid capacity words
and test the inferred tag semantics. No original type identity is claimed.

## Reproduction

From the repository root with pinned node and FDE index, Capstone 5.0.7
and Rust 1.95.0 targeting x86_64-unknown-linux-gnu, run

    python3 research/work-items/RE-001-i3906-paired-tag-loops/verify.py
    PYTHONPATH=tests python3 -m unittest test_paired_tag_loops_115
    python3 tools/byte_window_overlaps.py
    make catalogue-check

The [replay](offline.log) rebuilds the manifest-pinned probe with ThinLTO,
one codegen unit, O3 and overflow checks. The probe assumes non-unwinding
destruction and consumes storage without resetting the input.
Static inspection only. Neither target nor probe is executed.
