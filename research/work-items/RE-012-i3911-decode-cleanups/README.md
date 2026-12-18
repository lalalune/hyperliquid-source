# Two timed transport decoders place the same error cleanup at different offsets

RE-012 / transport / rust-core, #3911. Linux x86-64 hl-node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Addresses are ELF virtual addresses.

| Caller | Decode | Cleanup call | Cleanup | Bytes |
| --- | --- | --- | --- | ---: |
| 0x5860830 | 0x4e49110 | 0x586095a | 0x57d82b0 | 52 |
| 0x5860bb0 | 0x4e49490 | 0x5860cb7 | 0x57d8f30 | 60 |

The [40-byte decode](../RE-012-i3911-net-utils-maybe-block-in-place-wave2/README.md) and [timed decode](../RE-012-node115-timed-decode/README.md) lead to cleanup calls followed by unwind resume at 0x63f0a50. The first wrapper skips a zero outer flag and reads a tag at +8. The second reads the tag directly and sends tag 18 to the payload destructor at 0x57e44e0 with the address at +8.

Both wrappers skip tags below 15 and tag 16. Tag 15 passes the I/O word at +24 or +16 to 0x57e1970. The owned string path uses allocator slot 0x64df4a0, relocated to 0x635de30. Four-byte relocation fields with addend -4 occur at +39/+48 and +13/+47/+56 respectively. The allocator uses GOTPCREL and the direct exits use PLT32.

## Controls and limits

In the Rust model, reversing the two I/O fields changes exactly byte +46 and +54 respectively. Removing the exported pointer to pair_drop lets LLVM pass two words and grows the second wrapper to 67 bytes. These controls isolate layout and calling convention. They do not identify original source types.

The [registered I/O cleanup](../RE-002-node115-wave20-alloc-drop-link/README.md) replays at 206 bytes. The local representation helper is 170 bytes. The pair model emits 98 bytes versus 148 in the target. The target decrements shared counts and uses slots 0x64e4f98, 0x64e4fa0 and 0x64e4cb8. The first-pointer-null path uses a distinct slow exit for the second pointer. Resolving the payload variants behind that split remains open. Neither child nor caller receives credit.

## Replay

From the reference checkout with Rust 1.95.0 and Capstone 5.0.7 run

    python3 research/work-items/RE-012-i3911-decode-cleanups/verify.py
    PYTHONPATH=tests python3 -m unittest test_transport_decode_cleanups_115

Compare stdout with offline.log. Two complete wrappers match 100/112 raw and 92/92 outside relocation fields. The replay checks all five destinations and bit mutations at every byte. No captured code runs.
