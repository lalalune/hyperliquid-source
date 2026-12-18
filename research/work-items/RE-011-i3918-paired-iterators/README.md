# Two iterator cleanups in the HyperEVM system contract path

RE-011 / evm / rust-core, #3918. Linux x86-64 hl-node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Addresses below are ELF virtual addresses.

The [system contract inventory](../RE-011-node115-evm-dual-block-and-core-writer/README.md) identifies the enclosing function at 0x434bda0. At 0x434cfa7 it takes the address of RSP+736. The call at 0x434cfaf passes that address to 0x4355990. The next cleanup uses a different stack slot.

The first pointer and capacity at offsets 0 and 16 guard a sized release. IMUL scales capacity by 56. GOTPCREL at +32 selects 0x64df4a0, relocated to 0x635de30. The second pointer at +32 in the input object guards a tail transfer with the address of that field. PLT32 at code offset +52 resolves to 0x3d64d40. Both four-byte fields have addend -4.

The Rust model pairs two optional consuming iterators. Changing the first element from seven to eleven u64 words changes only code byte +21 from 56 to 88. For the second iterator, the loop advances by 192 and tests a callback table at row offset 40. The probe models the indirect call through table offset 32 with arguments from the row. Exporting a second use of the iterator makes the compiler share its drop routine. The resulting 283 bytes match the unplaced [existing iterator object](../RE-001-node115-state-type-drop-glue/README.md). Replay checks both allocator references, the unwind transfer and cleanup panic slot. No additional credit for this callee or the enclosing function.

## Reproduce

From the reference checkout with Rust 1.95.0 and Capstone 5.0.7 run

    python3 research/work-items/RE-011-i3918-paired-iterators/verify.py
    PYTHONPATH=tests python3 -m unittest test_evm_paired_iterators_115

Compare stdout with offline.log. The entire 57-byte wrapper matches 49 bytes raw and 49/49 outside relocation fields. Single-bit mutations at every byte are checked against the comparison and destination tests. No captured code runs. The callback semantics and concrete row types remain open. Tracing construction of the two stack fields could distinguish the model from other layouts with identical cleanup.
