# RE-011: raw transaction decoding and sender recovery

Task #3918, component `evm`. Linux x86-64 node #115 only: `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Question: what does `0x22def80`, the first step of the raw EVM transaction action, accept and reject?

| FDE | Bytes | Raw equal | Relocations | Other differences |
| --- | ---: | ---: | ---: | ---: |
| `0x22def80..0x22e040d` | 5,261 | 5,043 | 61 | 0 |

**Answer.** It decodes one EIP-2718 transaction from the whole input and recovers its sender, in the manner of reth's
`recover_raw_transaction`, for `EthereumTxEnvelope<TxEip4844>`.

## Observed in the target

- The one direct call is at `0x2a1de99` in `0x2a1dd50`. A second copy, `0x5ae6250`, has two other callers. It is not
  matched here.
- Three outcomes are errors: empty input (tag 0), a decoding failure or trailing bytes (tag 1), a failed recovery
  (tag 2). The decoder's reason is discarded.
- A first byte of 0 to 4 is a type byte and selects an arm through the jump table at `0x5e99a4`. Type 0 is decoded as a
  legacy transaction. 5 to 0x7f give "unexpected tx type".
- From 0x80 the input has no type byte. The fallback decoder tries legacy first and then the four typed forms. After
  it decodes a typed form it compares the type of the result with 0 and returns `UnexpectedType(0)` if they differ. The
  vendored alloy-consensus 2.1.1 does not have this comparison.
- Recovery calls `recover_signer_unchecked` after the check that rejects a high `s` value.
- EIP-4844 hashes its signing form in `0x2986420`. The other four encode into a vector first and hash that with
  `0x26746c0`.

## Source and assumptions

- `src/raw.rs` is written for this packet. The function and trait names follow reth and are not in the binary.
- `src/error.rs` is a model. The code establishes the first three tags, a one-byte tag and a size of 96 bytes. The other
  variants only give the type that size and a drop function, and their names and contents are unknown.
- `src/users.rs` keeps shared callees out of line, as they are in the node. It is not evidence for the node's callers.
- `crates/alloy-consensus` reads the vendored 2.1.1 sources in place, except `signed.rs` (MIT OR Apache-2.0). That copy
  has the comparison described above in `Signed::fallback_decode`. Whether the node uses another release or a patch is
  unknown.
- `crates/alloy-primitives` is a manifest for the vendored 1.7.3 sources with `asm-keccak` enabled.
- `crates/secp256k1` and `crates/keccak-asm` are stand-ins (MIT) so that no C library or registry crate is needed. Their
  code is not compared. The size of the hash stand-in matters: it decides whether `keccak256` stays out of line.

## Build

rustc 1.95.0, `opt-level = 3`, overflow checks, ThinLTO, 6 codegen units for the harness crate and 1 for its
dependencies. `Cargo.lock` has no registry entry. No linker runs, so the external symbols stay undefined.

```bash
python3 research/work-items/RE-011-node115-evm-raw-tx-recovery/verify.py --rebuild
python3 -m unittest tests.test_evm_raw_tx_recovery_115
```

## Checks and limits

- One complete `.eh_frame` FDE. Every byte outside relocations is equal.
- 29 operands bind to 29 different targets. All are checked, slots with their RELATIVE value or import name, and so are
  both jump tables, two message texts and the call in `0x2a1dd50`.
- Seven negative controls are rejected.
- `tools/unwind_compare_115.py` finds the frame program, CIE, personality and exception table equal. This was run once
  and is not part of `verify.py`.
- The code was compiled and compared, not executed. No node code was executed. The bodies of the callees are not
  compared here. The unit counts describe this harness; they are not a claim about the node's build graph.
