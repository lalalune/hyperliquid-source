# RE-011: decode of one ABI address argument

Task #3918, component `evm`. Linux x86-64 node #115 only: `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Question: what does `0x4e36d20` accept, and can vendored Alloy source reproduce it? It decodes one
`address` argument with `abi_decode_validate` inside `catch_unwind`. An error or a panic gives `None`.

| FDE | Bytes | Raw equal | Relocations | Other differences |
| --- | ---: | ---: | ---: | ---: |
| `0x4e36d20..0x4e36fad` | 653 | 602 | 14 | 0 |

## Observed in the target

- Input shorter than 32 bytes, or with a nonzero byte in the first 12, gives `None`. Bytes after the
  first 32 are accepted.
- On a caught panic it calls through slot `0x64e0b20` (`0x1560a40`) with no arguments, then
  `0x452a890` with the payload, and returns `None`.
- The one direct call comes from `0x547e630`. The inventory lists that caller under `assets`.
- The decode success tag is 12, as in `alloy-sol-types` 1.6.1. Version 1.7.3 uses 13.

## Inferred

- `argument_summary` and `panic_message` are stand-ins for the two panic-path callees. Only their
  call shape is modelled, not their bodies.
- All Rust names in the harness are placeholders.

## Build

rustc 1.95.0, `opt-level = 3`, overflow checks, ThinLTO, 3 codegen units for the harness crate.
`src/ballast.rs` adds unrelated `Vec` instances so that rustc keeps `Vec` code out of the decoder's
unit. It is not compared. The lockfile has no registry entries. The compared build uses an allocator
shim with undefined `_rjem_*` symbols and no linker; the `run` feature links the same source with the
system allocator.

```bash
python3 research/work-items/RE-011-node115-evm-address-decoder/verify.py --rebuild
python3 -m unittest tests.test_evm_address_decoder_115
```

## Checks and limits

- Complete `.eh_frame` FDE. Every byte outside relocations is equal.
- Eleven operands bind to distinct target addresses. The slots are checked with their RELATIVE values.
- 19 inputs run through the rebuilt source agree with the rule above. No node code was executed.
- Seven negative controls are rejected.
- Not compared: unwind data, LSDA and the final linked placement.
