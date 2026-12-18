# Three consuming iterators share a 648-byte stride but select two row loops

RE-001 / foundation / rust-alloc, #3906. Linux x86-64 hl-node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Addresses are ELF virtual addresses.

| Iterator | Checked call sites | Slice drop | Rust optimization |
| --- | --- | --- | --- |
| 0x2826700 | 0x2308036, 0x231bf7a, 0x236ca14, 0x2b7f04b | 0x2776f90 | 2 |
| 0x5953a30 | 0x5962139 | 0x5948190 | 3 |
| 0x59cf3f0 | 0x5b04f0d, 0x5b1ab66 | 0x5948190 | 3 |

Each 68-byte wrapper subtracts the current pointer at +8 from the end at +24. Shifting right by three and multiplying by the inverse of 81 modulo 2^64 divides a valid distance by 648. The allocation release independently multiplies capacity at +16 by 648. The direct slice call uses PLT32 at +34. GOTPCREL at +62 selects 0x64df4a0, relocated to 0x635de30. Both fields are four bytes with addend -4.

The [paired tag model](../RE-001-i3906-paired-tag-loops/README.md) supplies two conditional releases per pair. Here the pair starts are 56 and 352, separated by 296 bytes. Each releases the later field first and skips the earlier one for tag 2. Inner allocations use 32-byte elements. The iterator model takes a raw slice of remaining rows, independent of the original allocation base. Exact Rust types and build profile remain unknown.

## What changes with optimization?

At level 3 the complete 190-byte loop matches outside its GOTPCREL at +30. At level 2 the 252-byte loop explicitly compares against the high-bit sentinel and then tests zero. Its allocator reference at +43 resolves correctly. Four independent loads into RDI follow shifts of RSI in the compiler object and precede them in the target. The replay checks the instruction pairs and their operands. The 37 differing non-field bytes exclude this loop from registration. A next experiment could vary the compilation boundary around the paired drops.

## Reproduction

From the reference checkout with Rust 1.95.0 and Capstone 5.0.7 run

    python3 research/work-items/RE-001-i3906-iterator-tag-loops/verify.py
    PYTHONPATH=tests python3 -m unittest test_iterator_tag_loops_115

Compare stdout with offline.log. The three wrappers and one loop match 370/394 raw and 366/366 outside seven relocation fields. The same compiled wrapper is compared at distinct, non-overlapping targets. Replay checks each destination and single-bit mutations at each byte. No captured code runs.
