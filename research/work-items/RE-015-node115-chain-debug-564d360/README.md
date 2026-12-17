# RE-015 node 115: derived Debug of the Chain name enum at `0x564d360` (44 B, issue 3909)

Linux x86-64 node 115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data, never executed.
Component: `constants`. Change type: non-ui.

## What was wrong

The extent was registered as `node115-fde-twin-564d360`, std `<ErrorKind as Debug>::fmt`, dependency `rust-std`, with the note
"relocation destinations unverified". The twin scan compared only bytes outside relocation fields. The two table operands
decide what the function prints, and here they select `Local`, `Sandbox`, `Testnet`, `Mainnet`.

## Observations (offline.log, records.json)

- `0x564d360..0x564d38c` is a complete `.eh_frame` FDE. Length table `0x458700` (5, 7, 7, 7), pointer table `0x64ab968`.
- Its address is the fourth word of the vtable at `0x64ab570` (no drop glue, size 1, align 1).
- The bin `two` of the RE-008-node115-chainname-debug-forwarders harness (rustc 1.95.0, ThinLTO, overflow checks), linked with
  `--emit-relocs`, emits a 44-byte `<ChainName as Debug>::fmt`. 37 of 44 bytes are raw-equal. Every difference lies inside the
  two `R_X86_64_PC32` fields at +9 and +20. Our tables hold the same four names.

## Inference

A fieldless enum whose fmt writes only the variant name is a derived Debug. Display for this enum is the separate 106-byte
`0x1778c60`. The enum name comes from the "enum Chain" text next to the same four names in the `global_constants` unit.

## Related label fixes in the same commit

The other five twins of `0x15e9450` registered as std ErrorKind print h2 names. `0x15b0c60`, `0x16f6f60` and `0x2b406d0` print
`InactiveStreamId`, `UnexpectedFrameType`, `PayloadTooBig`, ... (`UserError`). `0x16ca740` and `0x24e6cb0` print `User`,
`Library`, `Remote` (`Initiator`). They keep their compiled body and relocation records and are now tagged
`vendored-crates`. No bytes are newly credited for them. No h2 build was compared here.

## Credit

The 44 bytes were already counted as a foundation dependency window. They move to first-party constants. No gate is changed.

## Reproduce

    python3 -B research/work-items/RE-015-node115-chain-debug-564d360/verify.py
    python3 -B research/work-items/RE-015-node115-chain-debug-564d360/verify.py --build
    python3 -B tools/run_tests.py --only tests/test_constants_chain_debug_115.py
