# A missing connection record skips the handle, an empty buffer does not

RE-012 / node-runtime / rust-core, #3927. Linux x86-64 hl-node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Addresses are ELF virtual addresses.

The [spawn field trace](../RE-005-node115-spawn-payload-fields/README.md) follows slot 0x64e7360 to 0x4784130. The LSDA at 0x34eda8 maps [1249,1259) and [1270,1280) to offsets 1337 and 1295. Each protects a call to 0x4772e50. Both pads save RAX in R14. The longer path conditionally calls 0x4783970 and calls 0x4763ad0 before clearing EBP. The shorter sets BPL to one. Both pass RSP+368 to 0x4783720 at 0x4784677.

## A one-byte distinction

The wrapper negates the first word. For the high-bit-only sentinel, JO at +10 selects +50 and returns without touching the handle. Zero leaves carry clear, so JAE at +12 selects +35 and still checks the handle at +56. Ordinary nonzero capacities release the byte buffer first. GOTPCREL at +28 has width four and addend -4. Slot 0x64df4a0 resolves to 0x635de30.

Moving Option from the outer record to its vector in the Rust model changes only byte +11. The overflow branch then also reaches +35. This distinguishes two plausible layouts even though both use the same sentinel and allocator. It does not identify the handle type. The tail dispatch through the first table word depends on the runtime handle. Tracing its producer remains open.

## Replay

From the reference checkout with Rust 1.95.0 and Capstone 5.0.7 run

    python3 research/work-items/RE-012-i3927-optional-record/verify.py
    PYTHONPATH=tests python3 -m unittest test_optional_record_115

Compare stdout with offline.log. The complete wrapper matches 48/52 raw and 48/48 outside the allocator field at optimization level 2. Replay checks three previously registered target hashes and mutates each wrapper byte. No credit for adjacent calls. No captured code runs.
