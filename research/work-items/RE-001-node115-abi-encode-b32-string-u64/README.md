# RE-001 (#3923): ABI encoder 0x44e67b0 for a (32 bytes, String, u64) tuple (dependency code)

- Target Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
  Static analysis only; the node was not executed.
- rustc 1.95.0 (59807616e 2026-04-14), opt-level 3, overflow checks, ThinLTO, codegen-units 2,
  ethers-core 2.0.14, ethabi 18.0.0, tikv-jemallocator 0.6.0 (global allocator), `#![forbid(unsafe_code)]`.
- Harness, scripts and test are adapted from RE-001-i3925-vaults-subaccount-abi-encode (same encoder family).

## Result

| FDE | Function | Bytes | Outside relocations | Relocation bytes |
| --- | --- | --- | --- | --- |
| `[0x44e67b0, 0x44e6975)` | ethers-core `<([u8; 32], String, u64) as AbiEncode>::encode` | 453 | 397/397 equal | 56 (14 fields) |

One newly registered window, 453 B, relocation-qualified (not raw-equal). It is published-crate code
monomorphized for one tuple type, registered as `foundation` / `vendored-crates:ethers-core` in
`dep-vendored-crates-06`. It is not first-party abci credit. No gate changes.

## Observations (from `offline.log`)

- `verify.py --rebuild` builds `harness/`, which only takes the address of the encoder. The 453-byte body,
  masked at its 14 relocation fields, occurs once in .text, at `0x44e67b0`.
- Every relocation resolves to the registered window whose label names the rebuilt callee: ethabi
  `encoder::encode` (GOT `0x64e0140` -> `0x169e350`), `drop_in_place::<Token>` `0x3d8fae0` (2 sites),
  `drop_in_place::<Vec<Token>>` `0x44e3500` (unwind path), jemalloc `malloc`/`sdallocx`, `handle_alloc_error`,
  `raw_vec::handle_error`, `panic_in_cleanup`, and `_Unwind_Resume` (PLT stub `0x63f0a50`).
- Negative controls: all 397 non-relocation bit flips, all 14 relocation offset shifts and the truncation are rejected.
- The body builds `vec![Token::FixedBytes(a.to_vec()), Token::String(b), Token::Uint(c.into())]` (tags 1, 6, 4;
  0x78-byte heap array of three 0x28-byte tokens), calls `encode`, and drops the three tokens and the array.
  The argument layout is String at +0x00, 32 bytes at +0x18, u64 at +0x38.
- The only rel32 site into `0x44e67b0` is `0x36c8eef`, inside `0x36c8a10` (2,469 B, no window; owners.tsv:
  unknown, listed by the staking and action-dispatch inventories). That caller formats a String first (GOT
  `0x64df6e8` with the Display function `0x46dd7f0`), and later calls the Agent digest `0x46e1cb0` and the
  recovery slot `0x64e0ad8`.

## Inferences and limits

- `[u8; 32]` is a layout stand-in. Any 32-byte type whose `Tokenize` gives `Token::FixedBytes` (e.g. `H256`)
  would compile to the same body; the binary does not tell them apart.
- What the caller hashes, and whose type the tuple is, is not established here. The window is labelled only by
  the published-crate function.
- 14 relocation fields are masked; their values come from the local link and are checked by destination, not
  compared with a rebuild.

## Reproduce

    python3 research/work-items/RE-001-node115-abi-encode-b32-string-u64/verify.py            # committed body
    python3 research/work-items/RE-001-node115-abi-encode-b32-string-u64/verify.py --rebuild  # needs cargo +1.95.0
    python3 tools/run_tests.py --only tests/test_abci_abi_encode_b32_string_u64_115.py
