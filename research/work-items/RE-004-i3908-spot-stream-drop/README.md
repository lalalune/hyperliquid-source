# RE-004 · Which spot stream survives an interrupted poll?

Assets / rust-core, #3908. Linux x86-64 hl-node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

The [compiled spot iterator](../RE-004-node115-spot-iterator-compiled/README.md)
identifies the polls and inner cleanup. Taking the address of the
destructor for its stream also exposes the complete outer cleanup
at 0x22fe930. The caller at 0x2359710 selects different storage for
the two protected polls. LSDA 0x2123f0 gives these relative offsets.

| Poll | Protected interval | Landing pad | Argument | Cleanup call |
|---|---|---|---|---|
| 0x235972c | [23,33) | +518 | R14 | 0x235991c |
| 0x23597cc | [182,193) | +539 | RSP+80 | 0x2359933 |

The destructor checks the pointer at +688 and capacity at +704 before
freeing the 16-byte descriptors. It drops the first inner slot and
tail-calls the same function on +344. LSDA 0x20cd0c covers [43,51)
with pad +73. On failure the second slot still drops before resume.
All three edges reach 0x2313440. Its 230-byte body independently
matches again, including five edges to 0x2444c50. Only the outer
105 bytes count. The original converter remains unresolved.

The verifier combines the prior stream definition with the allocator
and generic destructor in probe.rs. It uses Rust 1.95.0 for Linux
x86-64, ThinLTO, four codegen units and inline thresholds 150 and
480. The imported rollover helper is unused. With Capstone 5.0.7 and
the pinned FDE index, run from the root

    python3 research/work-items/RE-004-i3908-spot-stream-drop/verify.py
    python3 -m unittest discover -s tests -p test_spot_stream_drop_115.py

Raw equality is 84/105. All 81 bytes outside six object relocations
match. Every single-byte mutation changes a destination or breaks
comparison. Neither the model nor the captured executable runs.
