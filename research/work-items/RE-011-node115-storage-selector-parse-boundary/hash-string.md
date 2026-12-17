# Decode the string form of the storage block ID

RE-011 / EVM-RPC, Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Repository base `e1a6cc9d0d4ea8036c929ef5d640857e99dff502`. The [earlier packet](README.md#actual-positional-storage-carrier) traced the positional storage parameter through the wrapper to the callback and recovered the number branch. A padded 32-byte hash ending in 2a demonstrates the gap. The old number-only entry reports height 42 and cannot represent a hash.

| ELF virtual address | Observed behavior |
| --- | --- |
| `0x26e38cf` | Compares decoded string length with 66. Equality calls `0x2a31740`. Other lengths use the existing number parser through slot `0x64dfae0`. |
| `0x2a31750..0x2a31778` | Passes output width 32 through slot `0x64e1e48` to `0x167a9c0`. On success tag 3, copies both 16-byte halves in wire order. |
| `0x167a9da..0x167a9fc` | Removes a lowercase ASCII 0x prefix when present, then checks the remaining half-length against the output width. At input length 66, the width can match only after that prefix. |
| `0x167aaae`, `0x167ab30..0x167ab48` | Scalar decoding looks up high and low nibbles in the 256-byte table, shifts the high nibble left four and combines them. The existing [CPU dispatch evidence](../RE-002-node115-const-hex-avx2-dispatch/README.md) identifies the alternate AVX2 routine. |
| `0x26e393a..0x26e3941`, `0x26e3e69` | The successful string hash selects outer tag zero with byte 2 in the optional canonical-flag slot. The number arm has outer tag one. The Rust enum represents the two string outcomes. |

`evm_rpc::parse_block_id_text` takes already-decoded JSON string content. It preserves the old number API and exposes all 32 hash bytes. The tests distinguish a 66-byte hash from 65- and 67-byte zero-padded numbers, both hex letter cases, and input width versus digit rejection. This reconstructs the positional argument handoff. Snapshot selection, the object representation, exact error prose and CPU-specific machine-code equivalence remain open.

From the repository root:

```sh
python3 -B research/work-items/RE-011-node115-storage-selector-parse-boundary/verify_hash.py
cargo test --offline --locked --manifest-path src/evm-rpc/Cargo.toml
cargo run --offline --locked --manifest-path research/work-items/RE-011-node115-storage-selector-parse-boundary/hash-reference/Cargo.toml
```

The target verifier authenticates three complete indexed extents, resolves both relocated calls and checks all 256 nibble entries. The independent comparison uses the released Alloy EIP-1898 JSON visitor through `serde_json::from_value::<alloy_eips::BlockId>` (alloy-eips 1.8.3, serde_json 1.0.154). It receives strings after JSON decoding, matching this boundary. It provides an external reference for observable behavior without identifying the exact crate revision linked into the captured ELF. No captured code runs. See [offline results](hash-check.log).
