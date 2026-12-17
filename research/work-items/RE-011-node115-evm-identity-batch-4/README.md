# RE-011: node #115 ABI argument decoders and type-check failure helpers

Issue #3918, component `evm`. Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Addresses are ELF virtual addresses.

**Question:** which library code decodes the arguments of the read precompiles
and `CoreWriter` actions, and which argument types does it decode?

**Result:** 25 complete functions (7,030 bytes) compile from `alloy-sol-types`
1.6.1 and `const-hex` 1.14.0 with no difference outside recorded relocations.

| Functions | Range | Count | Bytes |
| --- | --- | ---: | ---: |
| Shared decoders `(uint32)`, `(address,uint64)`, `(uint64)` | `0x3896ec0..0x389733e` | 3 | 1,135 |
| `Error::type_check_fail_token`, one per argument tuple | `0x38977e0..0x3899297` | 21 | 5,523 |
| `const_hex` `encode_inner` | `0x4592620..0x4592794` | 1 | 372 |

This is vendored code, so the windows are registered as `foundation` with the
dependency `vendored-crates`. They do not count toward `evm`.

## Observations

Each helper stores the Solidity name of the tuple it rejects, and each decoder
calls one helper. That gives the argument types:

| `CoreWriter` action | Arguments |
| ---: | --- |
| 1 | `(uint32,bool,uint64,uint64,bool,uint8,uint128)` |
| 2 | `(address,bool,uint64)` |
| 3 | `(address,uint64,bool)` |
| 4, 5 | `(uint64)` |
| 6 | `(address,uint64,uint64)` |
| 7 | `(uint64,bool)` |
| 8 | `(uint64,uint8,uint64)` |
| 9 | `(address,string)` |
| 10 | `(uint32,uint64)` |
| 11 | `(uint32,uint128)` |
| 12 | `(uint64,address)` |
| 13 | `(address,address,uint32,uint32,uint64,uint64)` |
| 14 | rejected by the dispatcher |
| 15 | `(uint8,uint64,uint64)` |
| 16 | `(address,uint8)` |
| 17 | `(uint8,uint32,uint32,uint64)` |

| Read precompile | Arguments |
| --- | --- |
| `0x0800` | `(address,uint16)` |
| `0x0801`, `0x0811` | `(address,uint64)` |
| `0x0802` | `(address,address)` |
| `0x0803`, `0x0804`, `0x0805`, `0x0810` | `(address)` |
| `0x0806`, `0x0807`, `0x0808`, `0x080a` to `0x080e`, `0x0814` | `(uint32)` |
| `0x0809` | no decoder |
| `0x080f` | `(uint32,address)` |
| `0x0812` | `(uint64)` |
| `0x0813` | `(address,uint32)` |

`records.json` holds both maps; the verifier derives them from the jump table
`0x79e340`, the dispatch table `0x646e4e0` and the calls.

## Inferences and limits

- The types carry no field names. What each field means is not established here.
- `alloy` accepts any last byte in a `bool` word; nonzero decodes as true.
- The decoders are written here as one-line functions around
  `abi_decode_validate`. The node may call the library instance directly.
- The match needs the tuple checks in the codegen unit of their callers and
  `encode_inner` in another. The harness has two units and instantiates unused
  `const_hex` functions so that rustc splits them that way.
- `const-hex` 1.20.0 does not match; it inlines the encoder.
- `0x3897e00`, the `(address,string)` helper (1,182 bytes), is not matched. Only
  its type name and caller are used.
- The action decoders `0x38d3490..0x38d7f11` themselves are not matched.
- Linked placement and the callers are not compared.
- The `evm` identity gate stays false.

## Reproduce

`rustc 1.95.0`, release profile with thin LTO and overflow checks.

```sh
(cd research/work-items/RE-011-node115-evm-identity-batch-4 && sha256sum -c MANIFEST.sha256)
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-011-node115-evm-identity-batch-4/harness/Cargo.toml
python3 -B research/work-items/RE-011-node115-evm-identity-batch-4/verify.py --rebuild
```

Seven controls must fail: a flipped byte, a truncated body, a shifted target, a
missing relocation, an inconsistent operand binding, two swapped helpers with
equal code, and a wrong type name.
