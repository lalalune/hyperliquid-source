# RE-001 (#3925): sub-account address ABI encoder 0x44e8140 (dependency code)

- Target Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- rustc 1.95.0 (59807616e 2026-04-14), opt-level 3, overflow checks, ThinLTO, codegen-units 2,
  ethers-core 2.0.14, ethabi 18.0.0, tikv-jemallocator 0.6.0 (global allocator), `#![forbid(unsafe_code)]`.

## Result

| FDE | Function | Bytes | Outside relocations | Relocation bytes |
| --- | --- | --- | --- | --- |
| `[0x44e8140, 0x44e82c5)` | ethers-core `<(String, Address, u64, u64) as AbiEncode>::encode` | 389 | 345/345 equal | 44 (11 fields) |

One newly registered window, 389 B, relocation-qualified (not raw-equal). It is published-crate code
monomorphized for the vaults seed tuple. It is registered as `foundation` / `vendored-crates:ethers-core`
in `dep-vendored-crates-06`, so it is **not vaults credit**. No gate changes.

## Observations (from `offline.log`)

- `verify.py --rebuild` builds `harness/`, which only takes the address of
  `<(String, Address, u64, u64) as AbiEncode>::encode`. The 389-byte body, masked at its 11 relocation
  fields, occurs once in .text, at `0x44e8140`.
- Every relocation resolves to the registered window whose label names the rebuilt callee: ethabi
  `encoder::encode` (GOT `0x64e0140` -> `0x169e350`), `drop_in_place::<Token>` `0x3d8fae0` (2 sites),
  `drop_in_place::<Vec<Token>>` `0x44e3500` (unwind path), jemalloc `malloc`/`sdallocx`, `handle_alloc_error`,
  `panic_in_cleanup`, and `_Unwind_Resume` (PLT stub `0x63f0a50`).
- The only rel32 site into `0x44e8140` is `0x366ade4`, inside the registered vaults window
  `new_sub_account_user` `0x366aca0` (RE-007 batch 1). Batch 1 reads the seed as
  (`"createSubAccount"`, master address, number of existing sub-accounts, time in ms). The tuple layout here,
  with String +0x00, u64 +0x18, Address +0x20 and u64 +0x38, matches the offsets that window passes.
- Negative controls: each of the 345 non-relocation bit flips is rejected, all 11 relocation offset shifts are
  rejected, and truncation is rejected.
- `control.py` uses a hand-written `ethabi::encode(&vec![Token::String, Token::Address, Token::Uint,
  Token::Uint])` over `(String, [u8; 20], usize, u64)`. It is also 389 B with the same instruction multiset,
  but the address copy and the U256 zeroing are scheduled after the string move, and its masked body
  occurs nowhere in .text. `ethabi::encode(&tuple.into_tokens())` on the same tuple gives the target body,
  and is what `AbiEncode::encode` does.

## Inferences and unknowns

- The node most likely calls `(..).encode()` from ethers-core's `AbiEncode` on a
  `(String, Address, u64, u64)` tuple. A first-party function written as `ethabi::encode(&t.into_tokens())`
  compiles to the same bytes, so the bytes alone cannot tell the two apart. The conservative attribution is
  dependency code.
- The count is typed `u64` here. A `usize` count cast to `u64` before the tuple is built gives the same
  bytes.

## Reproduce

    python3 research/work-items/RE-001-i3925-vaults-subaccount-abi-encode/verify.py            # committed bodies
    python3 research/work-items/RE-001-i3925-vaults-subaccount-abi-encode/verify.py --rebuild  # cargo +1.95.0
    python3 research/work-items/RE-001-i3925-vaults-subaccount-abi-encode/control.py
    python3 research/work-items/RE-001-i3925-vaults-subaccount-abi-encode/register.py          # idempotent
    python3 -m unittest tests/test_vaults_i3925_subaccount_abi_encode_115.py
