# RE-011: node #115 address read precompiles `0x0803`, `0x0805`, `0x0810`

Issue #3918, component `evm`. Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Addresses are ELF virtual addresses.

**Question:** does one shared reader, written independently in Rust, compile to
the complete callbacks that the dispatch table selects for these addresses?

**Result:** yes. Every byte outside the recorded relocation fields is equal.

| Function | Body | Bytes |
| --- | --- | ---: |
| `0x0803` withdrawable | `0x38df640..0x38dfb4b` | 1,291 |
| `0x0810` core user exists | `0x38e3cf0..0x38e41eb` | 1,275 |
| `0x0805` delegator summary | `0x38e7c90..0x38e819b` | 1,291 |
| `alloy-sol-types` `Error` drop glue, called by all three | `0x38f9750..0x38f9825` | 213 |

The drop glue is dependency code and is registered as such, not under `evm`.

## Observations

- Input over 2,000 bytes, or `1000 + 33 * input` over the gas limit, is out of gas.
- The argument is decoded under `catch_unwind`. A decode error or a caught panic
  both return the text `Invalid input`.
- The decoded Solidity type is the tuple `(address)`, not `address`. The failure
  helper `0x38983b0` stores that nine-byte name. A plain `address` decoder
  compiles to the same `0x0810` bytes and differs only in this callee.
- `0x0810` hashes the 20 raw address bytes with no length prefix and probes the
  users map at context `+0x40` through `0x3ed26e0`. It returns a `bool`.
- `0x0803` takes the first DEX from the vector at context `+0x08` and returns one
  `u64` from the function in slot `0x64e5078`.
- An empty DEX vector makes `0x0803` panic at
  `l1/src/dex_registry/clearinghouses.rs:11:29`, through `Result::unwrap` on node
  error tag `0x156`. That error is 112 bytes with 16-byte alignment.
- `0x0805` passes the state at context `+0x20` to the function in slot
  `0x64e7098` and encodes its four `u64` words.
- Output is charged at 33 gas per byte before a second limit check.

## Inferences and limits

- Names are descriptive. Only the binary facts above are established.
- Stack-slot sharing constrains the source: the read returns encoded bytes, and
  `Bytes` is created afterwards. `0x0805` matched only with
  `into_boxed_slice()` before that conversion. Equivalent source may exist.
- The argument is unwrapped from its tuple inside the caught closure. For `0x0810`, plain,
  parameter and sequence decoding of the tuple all compiled to the same bytes.
- `node_state`, `panic_message` and the `NodeError` variants other than `0x156`
  are stand-ins for signatures and layouts. Their bodies are not recovered.
- Crate versions are compatible, not proven by the target.
- Linked placement and the callers are not compared.
- The `evm` identity gate stays false.

## Reproduce

`rustc 1.95.0`, release profile with thin LTO and overflow checks.

```sh
(cd research/work-items/RE-011-node115-evm-identity-batch-2 && sha256sum -c MANIFEST.sha256)
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-011-node115-evm-identity-batch-2/harness/Cargo.toml
python3 -B research/work-items/RE-011-node115-evm-identity-batch-2/verify.py --rebuild
```

Nine controls must fail: a flipped byte, a truncated body, a shifted target, a
missing relocation, a wrong table address, an inconsistent operand binding, a
plain `address` type, a wrong error layout and a wrong panic location.
