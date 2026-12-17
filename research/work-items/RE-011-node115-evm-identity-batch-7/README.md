# RE-011: node #115 deposit log decoders `0x3897340` and `0x3897560`

Issue #3918. Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Addresses are ELF virtual addresses.

**Question:** which source compiles to the two log decoders that `0x42100c0` calls?

**Result:** `alloy-sol-types` 1.6.1 `SolEvent::decode_log_validate`, for two events.
Both complete functions are equal outside their relocation fields.

| Function | Event | Bytes | Relocations |
| --- | --- | ---: | ---: |
| `0x3897340..0x3897558` | `Transfer(address indexed,address indexed,uint256)` | 536 | 8 |
| `0x3897560..0x389775e` | `Received(address indexed,uint256)` | 510 | 8 |

This closes `0x3897560`, which
[RE-011-node115-received-event-decoder](../RE-011-node115-received-event-decoder/README.md)
and batch 1 left open. Both bodies are dependency code compiled for a first-party
event type, so they are registered as dependency code.

## Observations

- The topic count is checked first, then the signature hash, then that the data has
  at least 32 bytes. The error tags are `0x0b`, `0x07` and `0x01`; success is `0x0c`.
- The twelve bytes before each address are not checked, although the decoder is the
  validating one: alloy 1.6.1 validates the data but not the topics. Data after the
  first word is ignored.
- The only direct calls found are `0x42104be` and `0x4210124`, both in `0x42100c0`.
- `verify.py` checks the signature hashes, texts, error drop and both calls in the
  target, because relocation masks hide those operands.

`src/evm/src/deposit_logs.rs` implements both decoders without `alloy`.

## Inferences and limits

- The match needs two things together, and neither is enough alone:
  - the validating decoder. `decode_log` copies the amount through the stack and
    leaves the short-data error partly unset;
  - a decoder that is visible outside its codegen unit. Otherwise LLVM drops the
    returned pointer.
- For the second, the harness instantiates the three argument decoders that precede
  these functions in the node. They only affect placement.
- The caller in the harness is a stand-in. Field names are descriptive.
- Linked placement and the caller `0x42100c0` are not compared. Nothing was executed.
- The `evm` identity gate stays false.

## Reproduce

`rustc 1.95.0`, release profile with thin LTO and overflow checks. All dependencies
are vendored in this repository; `alloy-sol-types` 1.6.1 is the copy in batch 6.

```sh
(cd research/work-items/RE-011-node115-evm-identity-batch-7 && sha256sum -c MANIFEST.sha256)
python3 -B research/work-items/RE-011-node115-evm-identity-batch-7/verify.py --rebuild
```
