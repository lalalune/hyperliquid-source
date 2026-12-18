# The same 88-byte row slice is dropped at two unwind depths

RE-001 / foundation / rust-alloc, #3906. Linux x86-64 hl-node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Addresses are ELF virtual addresses.

The [sysroot census](../RE-002-node115-sysroot-residual-census/README.md) identifies the 934-byte slice drop at 0x2ee8820. The caller at 0x2eea5d0 has a direct call there at 0x2eea6c0. Its LSDA at 0x28fae0 covers offsets [240,245) and selects landing offset 273. The pad saves RAX and passes RSP+8 to 0x2ee7920 at 0x2eea6e9. It then calls 0x2ee76e0 and resumes unwinding at 0x63f0a50.

## What the guard owns

The wrapper loads a pointer, length and capacity. It calls the same slice destructor through PLT32 at +20. Its own LSDA at 0x28f86c covers [16,24) and selects landing offset 55. Both paths test capacity and multiply by 88 before release. GOTPCREL at +45 and +74 selects 0x64df4a0, relocated to 0x635de30. The exceptional path uses PLT32 at +82 to resume at 0x63f0a50. All fields have width four and addend -4.

The Rust model holds the allocation in a zero-length vector of manually dropped rows while explicitly destroying the live slice. It uses the census layout and asserts the 88-byte stride. The local slice helper is only 100 bytes and delegates row drop. The replay separately checks the prior 934-byte body outside its four remaining relocation fields, their destinations and eight RIP-relative references. Only the wrapper receives credit. Which ranges of rows the two calls consume remains open. The shared target alone does not imply a repeated drop of the same elements.

## Replay

From the reference checkout with Rust 1.95.0 and Capstone 5.0.7 run

    python3 research/work-items/RE-001-i3906-slice-guard/verify.py
    PYTHONPATH=tests python3 -m unittest test_slice_guard_115

Compare stdout with offline.log. The complete wrapper matches 72/86 raw and 70/70 outside relocation fields. Replay tests mutations at every position and checks all four destinations independently. No captured code runs.
