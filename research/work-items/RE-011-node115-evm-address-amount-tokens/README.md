# RE-011: token list of an `(address,uint64)[]` precompile reply

Task #3918, component `evm`. Linux x86-64 node #115 only: `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Question: what is the private callee `0x3d72360` of precompile callback `0x38e81a0`, and can
vendored source reproduce it? Yes. It is Alloy's `Vec::from_iter` over reply rows, collecting one
`(WordToken, WordToken)` per row before ABI encoding.

| FDE | Bytes | Raw equal | Relocations | Other differences |
| --- | ---: | ---: | ---: | ---: |
| `0x3d72360..0x3d724d4` | 372 | 360 | 3 | 0 |

## Observed in the target

- Rows are 32 bytes. The integer is at +0 and the 20-byte address at +8.
- Each output is 64 bytes, alignment 1: 12 zero bytes and the address, then 24 zero bytes and the
  integer in big-endian order.
- The only direct call from `0x38e81a0` is at `0x38e8638`.

## Inferred

- **The row is a struct.** rustc places the address first in a `(Address, u64)` tuple, so the
  integer load moves from +0 to +24. A `sol!` struct with the same two fields gives +0. The tuple
  version was built and differs there; the control `tuple_row_layout_rejected` repeats that check.
- The names `Row`, `user` and `amount` are placeholders. What the precompile reports is not
  established here, and `0x38e81a0` itself is still unmatched.

## Build

rustc 1.95.0, `opt-level = 3`, overflow checks, ThinLTO, 8 codegen units for the harness crate
(16 also matches; 2 and 4 do not). `alloy-sol-types` 1.6.1 comes from the batch 6 packet, the other
crates from `src/*/vendor`. The lockfile has no registry entries. The compared build uses an
allocator shim with undefined `_rjem_*` symbols and no linker. The `run` feature links the same
source with the system allocator, to execute it.

```bash
python3 research/work-items/RE-011-node115-evm-address-amount-tokens/verify.py --rebuild
python3 -m unittest tests.test_evm_address_amount_tokens_115
```

## Checks and limits

- Complete `.eh_frame` FDE. All 360 bytes outside relocations are equal.
- Relocations bind to `_rjem_malloc` (slot `0x64df480`) and `raw_vec::handle_error` (slot
  `0x64df498`), each with its RELATIVE value.
- Replies for 0 to 3 rows equal ABI words written by hand in the verifier. This tests the rebuilt
  source. No node code was executed.
- Seven negative controls are rejected.
- Not compared: unwind data and the final linked placement.
