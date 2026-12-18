# RE-001 · Vector releases around two outcome bucket loops

Foundation #3906, rust-alloc. Linux x86-64 hl-node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 14aeaea01a0167bdf4e4b73100f53326d75811aa. Addresses are ELF VAs.

The [history asset packet](../RE-001-node115-l1-history-asset/README.md)
left 0x1893e40 open. Which allocation size does this cleanup use, and
does it agree with the stride of the element destructor?

## Evidence

At 0x18d8166, 0x18d8201 and 0x18d8260 the caller passes RSP+0x50,
RSP+0x1d8 and RSP+0x350 respectively to 0x1893e40. Each destination in
the [replay](offline.log) saves the vector address, calls its element
loop at +4 and tests capacity at offset zero. Zero skips the free.
Otherwise the pointer comes from the next word. The shift and LEA
at +21 and +25 give two distinct allocation sizes.

| Parents | Loop VA | Size per entry | Inner string model offsets |
|---|---|---|---|
| Five including 0x188e340 | 0x2328950 | 32 × 5 | 0, 32, 64, 88 |
| Five including 0x1893e40 | 0x23248a0 | 64 × 3 | 0, 32, 64, 88, 144 |

The [prior census](../RE-008-alt-spot-evm-outcome/README.md) identifies
these loops with Outcome and SettledOutcome bucket models. We recompare
both loops (123 and 163 bytes) via the object symbols, counting neither.
The model uses fixed layouts and exported function pointers to preserve
the vector argument. Without those pointers the compiler split the
argument and produced 65-byte wrappers. The probe is for static comparison
only. It consumes storage without resetting the vector and assumes
non-unwinding element destruction. Exact field types remain unknown.
Next trace construction at the three stack locations.

Each 40-byte parent has PLT32 at +5 and GOTPCREL at +34, both four
bytes with addend -4. The latter resolves to 0x64df4a0 then 0x635de30
via RELATIVE, consistent with _rjem_sdallocx. [Records](records.json)
retain 324/400 raw and 320/320 non-field matches. Swapping models
changes +24 and +28. Single-bit mutations at every byte fail comparison
or edge checks. Only the ten distinct parent FDEs enter the registry.

## Reproduction

Use the manifest-pinned probe, Rust 1.95.0 x86_64-unknown-linux-gnu,
Capstone 5.0.7 and the pinned node and FDE index. From repository root run

    python3 research/work-items/RE-001-i3906-outcome-vector-release/verify.py
    PYTHONPATH=tests python3 -m unittest test_outcome_vector_release_115
    python3 tools/byte_window_overlaps.py
    make catalogue-check

The verifier builds one ThinLTO codegen unit at O3 with overflow checks
and reads the unlinked object. It never executes captured code.
