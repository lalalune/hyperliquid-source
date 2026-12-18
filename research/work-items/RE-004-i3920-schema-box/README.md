# Box release around the HIP-3 schema destructor

RE-004 / dex-registry / rust-core, #3920. Linux x86-64 hl-node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. All addresses are ELF virtual addresses.

The [creation path](../RE-010-node115-dex-disable-precedence/creation-asset-index/README.md) reaches 0x447edf0. At 0x447f81e one path clears EBX and jumps to 0x447f827. Another saves RAX in R14 and sets BL to one. Both pass RSP+64 to 0x44e2e80 at 0x447f82c and then test BL.

## Release after either outcome

The wrapper loads the boxed pointer, passes it to 0x44e0cd0 and tail-jumps to the sized allocator release with size 176 and zero flags. Its LSDA at 0x33c908 uses unsigned call-site fields. The row 07 08 26 00 covers [7,15) including the call at +10. Landing offset 38 preserves the exception, releases the same allocation with the same size and resumes unwinding at 0x63f0a50.

Both allocator fields (+34 and +53) are GOTPCREL and select 0x64df4a0 relocated to 0x635de30. The inner destructor and unwind resume fields (+11 and +61) are PLT32. All four fields have width four and addend -4.

The [existing schema comparison](../RE-007-node115-dex-registry-identity-batch-12/README.md) is linked to this 320-byte child by node115-xcopy-44e0cd0. Replay checks its archived compiler section and twelve references. The probe uses an out-of-line callback as the inner drop boundary. It does not reproduce schema semantics. Increasing the boxed size to 184 changes only bytes +16 and +42. Only the outer 65-byte cleanup receives credit. The reason the caller distinguishes the two BL states remains open.

## Replay

From the reference checkout with Rust 1.95.0 and Capstone 5.0.7 run

    python3 research/work-items/RE-004-i3920-schema-box/verify.py
    PYTHONPATH=tests python3 -m unittest test_schema_box_115

Compare stdout with offline.log. The full wrapper matches 49/65 raw and all 49 non-field bytes. The verifier tests single-bit mutations at each position and checks every relocation destination. No captured code runs.
