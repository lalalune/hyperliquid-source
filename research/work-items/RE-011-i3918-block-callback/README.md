# HyperEVM block cleanup shares a callback slot with the normal exit

RE-011 / evm / rust-core, #3918. Linux x86-64 hl-node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. All addresses are ELF virtual addresses.

The [block execution inventory](../RE-011-node115-evm-dual-block-and-core-writer/README.md) identifies 0x433dc40. Its LSDA at 0x334c80 has the call-site row 96 03 ce 02 a8 16 00. The ULEB values describe start 406, length 334, landing offset 2856 and action zero. The call at 0x433dde3 falls within that interval. The pad at 0x433e768 saves RAX and passes RSP+576 to 0x4356090 at 0x433e773.

## Which callback runs?

During initialization 0x433dda3 materializes 0x6485430 and stores it at RSP+616. The relative relocation at 0x6485450 selects 0x43bdfc0, a one-byte RET. The normal exit reloads the table at 0x433e55b and calls through +32 at 0x433e57b. The cleanup loads its table at argument offset 40, the same stack slot, and tail-jumps through the same entry. This resolves the initial callback only. A later write through an alias could select another table. Tracing writes across the intermediate calls remains open.

Both paths test a signed capacity and scale positive values by 48. The cleanup's only object relocation is a four-byte GOTPCREL at +32 with addend -4. It resolves to 0x64df4a0 and then 0x635de30. The separate callback displacement is ordinary instruction data. Switching from entry four to entry three changes only byte +50 from 32 to 24.

## Reproduction

From the reference checkout with Rust 1.95.0 and Capstone 5.0.7 run

    python3 research/work-items/RE-011-i3918-block-callback/verify.py
    PYTHONPATH=tests python3 -m unittest test_evm_block_callback_115

Compare stdout with offline.log. The Rust layout model matches 58/62 raw and 58/58 outside relocation fields. Replay mutates each byte and checks the destination separately. Only the full cleanup FDE receives credit. The original type and callback semantics remain unknown. No captured code runs.
