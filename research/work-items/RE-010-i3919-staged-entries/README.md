# Staged exchange entries and the remaining iterator have separate cleanups

RE-010 / exchange / rust-core, #3919. Linux x86-64 hl-node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Addresses are ELF virtual addresses.

At 0x231be40 the caller measures a pointer distance, shifts right by three and multiplies by 0x2c3f35ba781948b1, the inverse of 81 modulo 2^64. A valid distance thus counts 648-byte records. Stores at 0x231beac, 0x231beb0 and 0x231beb5 put R15, RBP and R12 at RSP+0, +8 and +16.

## Which allocation is released?

LSDA 0x20ef30 distinguishes two calls to 0x2776f90. The range [172,177) selects offset 295. The range [207,212) selects offset 257. At the first pad 0x231bf67 saves RAX and passes RSP to 0x2307c30. Only after this call does the code pass RBX to the [iterator cleanup](../RE-001-i3906-iterator-tag-loops/README.md) at 0x231bf7a. The earlier protected range [63,82) lands at +308, bypassing the stack descriptor cleanup.

The stack descriptor holds pointer, length and capacity. The loop calls 0x23023a0 through PLT32 at +36 and advances by 648. Capacity independently scales by 648 before the GOTPCREL tail release at +82. Both fields have width four and addend -4. Slot 0x64df4a0 resolves to 0x635de30.

The probe adapts the MIT [entry layout](../RE-010-i3919-exchange-entry-drop/probe/exch/src/lib.rs) and reconstructs the outer release with an owned vector. At optimization level 2 the local entry helper differs at 20 non-field bytes in two load/shift regions. Replay checks both prior compiler bodies independently, including four entry allocator references and the iterator exits. Only the 98-byte wrapper receives credit. The producer of the stack allocation and its original type remain open.

## Replay

From the reference checkout with Rust 1.95.0 and Capstone 5.0.7 run

    python3 research/work-items/RE-010-i3919-staged-entries/verify.py
    PYTHONPATH=tests python3 -m unittest test_staged_entries_115

Compare stdout with offline.log. The wrapper matches 90/98 raw and all 90 outside relocation fields. Replay tests bit mutations at every position and both destinations. No captured code runs.
