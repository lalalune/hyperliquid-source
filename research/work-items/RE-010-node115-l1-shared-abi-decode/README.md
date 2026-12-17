# RE-010: node #115 `utils::abi_decode` instances for the CoreWriter arguments

Issue #3914, component `l1-shared`; the caller belongs to `evm` (#3918). Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
The binary is only read, never executed.

This packet replaces `RE-011-node115-evm-core-writer-decoders` (commit `4d09e43db2`), which credited the same 14
windows to `evm`. The compiled bodies are identical; only the owner and the names changed.

**Question:** what source produces the CoreWriter argument decoders at `0x38d3880..0x38d7f11`, which
`RE-011-node115-evm-identity-batch-4` typed but left unmatched?

**Result:** 14 decoders (17,953 bytes) and one shared library function (450 bytes) compile from the Rust in
`harness/` with no difference outside recorded relocations. Two decoders of the same group stay open.

## Source form

```rust
fn abi_decode<T>(decode: impl FnOnce() -> alloy_sol_types::Result<T>) -> Option<T> {
    match catch_unwind(AssertUnwindSafe(decode)) {
        Ok(result) => result.ok(),
        Err(payload) => { argument_summary(); panic_message(payload); None }
    }
}
abi_decode(|| <(Uint<32>, Uint<64>)>::abi_decode_sequence_validate(input))
```

| Action | Function | Arguments | Bytes |
| ---: | --- | --- | ---: |
| 1 | `0x38d3eb0` | `(uint32,bool,uint64,uint64,bool,uint8,uint128)` | 2,289 |
| 2 | `0x38d5f60` | `(address,bool,uint64)` | 1,505 |
| 3 | `0x38d47b0` | `(address,uint64,bool)` | 1,880 |
| 4, 5 | `0x38d3880` | `(uint64)` | 263 |
| 6 | `0x38d6550` | `(address,uint64,uint64)` | 1,499 |
| 7 | `0x38d5490` | `(uint64,bool)` | 963 |
| 8 | `0x38d4f10` | `(uint64,uint8,uint64)` | 1,407 |
| 10 | `0x38d7ba0` | `(uint32,uint64)` | 881 |
| 11 | `0x38d7830` | `(uint32,uint128)` | 875 |
| 12 | `0x38d6ed0` | `(uint64,address)` | 929 |
| 13 | `0x38d5860` | `(address,address,uint32,uint32,uint64,uint64)` | 1,781 |
| 15 | `0x38d7280` | `(uint8,uint64,uint64)` | 1,451 |
| 16 | `0x38d6b30` | `(address,uint8)` | 928 |
| 17 | `0x38d3990` | `(uint8,uint32,uint32,uint64)` | 1,302 |

The action numbers come from the dispatch table read by `RE-011-node115-evm-identity-batch-4`.
`0x3916b00` is `alloy-sol-types` code and is registered with the `vendored-crates` dependency.

## Observations

- The bodies are the unlinked compiler output. Operand fields are zero there; none is filled from the target.
- Each of the 32 symbols selects one target value in all 15 bodies, and no two symbols share one. The
  type-check helper that each decoder calls is the one batch 4 named for the same tuple.
- A decoder returns `None` for an ABI error and for a panic. After a panic it calls `0x1560a40` (cached
  argument summary), turns the payload into a `String` with `0x452a890`, and drops the string.

## Inferences

- `abi_decode_sequence_validate` fits all tuples. `abi_decode_validate` gives other sizes for tuples of three
  or more words, and `abi_decode_params_validate` for three words. The one- and two-word decoders cannot tell
  the first two apart (`offline.log`).
- Ownership by `l1/src/utils.rs` is inferred, not proven for each body. The sibling `0x38d3310` has the same
  panic path, and its caller passes it the string `utils::abi_decode` (`0x434687d..0x4346898`). The neighbours
  `0x38d3100` and `0x38d7f20` hold the source locations `utils.rs:19:42` and `utils.rs:121:5`. Only the
  argument types belong to CoreWriter. The evidence was pointed out by the l1-shared lead.
- The name `panic_message` is ours. The string is unused, which suggests a removed or disabled
  log call; that is a guess.
- The decoders return plain tuples here. A struct with the same field layout would compile alike.

## Limits

- `weights.rs` adds unrelated `alloy-sol-types` instances so that rustc splits codegen units as #115 does.
  Without them the word checks are inlined at another stage and sizes differ. They are not compared.
- `0x452a890` (541 bytes), `0x1560a40` and `0x3918580` (140 bytes) are compared only as call targets; their
  bodies in this build differ from the target.
- `0x38d3490` `(address,string)` and `0x38d3310` (one 256-bit word, called from `0x4346898`) are not matched.
- The dispatcher `0x38bf120`, linked placement and unwind tables are not compared. The `l1-shared` identity gate stays false.

## Reproduce

```sh
(cd research/work-items/RE-010-node115-l1-shared-abi-decode && sha256sum -c MANIFEST.sha256)
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-010-node115-l1-shared-abi-decode/harness/Cargo.toml
python3 -B research/work-items/RE-010-node115-l1-shared-abi-decode/verify.py --rebuild
```

Six controls must fail: a flipped byte, a truncated body, a shifted target, a missing relocation, two
swapped decoders and a wrong argument type.
