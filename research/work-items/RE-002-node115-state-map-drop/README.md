# RE-002 (#11390) - account-override storage-map drop glue

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Result

Three complete `.eh_frame` FDEs (317 bytes) are equal to functions of a
rustc 1.95.0 ThinLTO build at one codegen unit outside the relocation fields
(289 raw-equal bytes; the other 28 are the relocation fields themselves, see
`census.json`):

| #115 | bytes | compiled function |
|---|---|---|
| 0x14512b0 | 52 | `drop_in_place<Option<std HashMap<B256, B256, DefaultHashBuilder>>>`, argument-promoted |
| 0x29ea330 | 52 | the same body (second copy) |
| 0x29ef890 | 213 | drop of a struct `{balance: Option<U256>, nonce: Option<u64>, code: Option<Bytes>, state, state_diff: Option<std HashMap<B256, B256>>}` |

The struct drop at 0x29ef890 calls 0x29ea330 on its cleanup path in both
#115 and the build; `census.py` checks that its masked calls reach
0x29ea330, the GOT slot of the statically linked jemalloc `sdallocx`
(0x64df4a0) and `_Unwind_Resume`.

## Observations, inferences, unknowns

- Observed: the map stride in #115 is 0x28 bytes (a 32-byte table and an
  8-byte hasher), entries are 64 bytes, and the code drop is a `bytes::Bytes`
  vtable call. The 0x29ef890 drop is reached from 0x2a2ffe0, which also calls
  revm-bytecode `Bytecode::new_legacy` and the revm-state `Account` drop,
  so that caller applies EVM state overrides.
- Inferred: the struct is an `AccountOverride`-like state override type whose
  maps are `std` maps with the 8-byte alloy-primitives default hasher. It is
  not alloy-rpc-types-eth 1.7.3 `AccountOverride` (its `B256HashMap` has a
  zero-size hasher, map stride 0x20). The owning crate is not identified, so
  the windows are tagged `rust-core` drop glue, not first-party credit.
- Pins that matter (see `offline.log`): one codegen unit (16 and 256 inline
  the cleanup drop and give 237 bytes), and `bytes` 1.11.1 (1.12.2 differs in
  one byte at offset 17 of the struct drop).
- Unknown: 0x14510b0 (213 bytes) is the same kind of drop with a 24-byte larger
  prefix (Bytes at +0x50); its field list is not recovered and it is not
  registered here.

## Reproduce

    build.sh A; build.sh B       (two clean output directories)
    python3 census.py --write A B
    python3 census.py            (verify stored records against #115)
    python3 tools/run_tests.py --only tests/test_state_map_drop_115.py
