# RE-012 #11361: BLOCKHASH of a block whose hash was not kept, node #115

- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
  Static work only: the functions are interpreted from the pinned file and never executed. ELF addresses.
- Question: what does a contract get from `BLOCKHASH(n)` when `n` is inside the 256-block window but the
  EVM state has no hash for it?

## Observed

- Both compiled copies of the opcode (`0x2995350` with a cache, `0x29951e0` without) ask the provider
  `0x43c8b20` when `n < NUMBER <= n + 256`. Outside that window they push zero and do not ask.
- The provider searches the map at EVM state +0x1b20. On a miss it formats `n` in decimal, hashes the text with
  Keccak-256 (`0x43c8bf8..0x43c8e69`) and returns that. It never returns zero for a missing block.
  `BLOCKHASH(5)` is then `ceebf77a...ce0c1`, the Keccak-256 of the one character `5`.
- The commit of block N keeps the hashes from N - 256 to N, 257 in all
  ([evm-head](../RE-012-i11361-evm-head/README.md)). So the oldest number that the opcode can name is still kept.

The body of `0x43c8b20` was already matched in
[RE-011](../RE-011-node115-evm-block-hash-43c8b20/README.md); this packet runs it below the opcode and connects the
result to `hl-node`.

`vectors.tsv` has 71 pairs of NUMBER and operand with the word on the stack, for a state without any hash. 37 are
inside the window. Each was run through both copies and both layouts of the map (ring and B-tree), with equal results.

## In the code

- `src/evm/src/db_adapter.rs`: `missing_block_hash` is the hash of the decimal number. `EvmDatabase::block_hash` of
  the EVM state answers it for an unknown block; it was zero.
- `src/evm/src/fork_state.rs`: 257 hashes are kept; it was 256.
- `src/hl-node/src/http_server/evm_call.rs`: a simulation reads the overrides and then the EVM state. The digest
  of the L1 block with the same number is no longer used; EVM blocks have their own numbers.

`block_hashes_that_were_not_kept_match_115` sends all 71 pairs through `eth_call` over loopback HTTP.

## Not covered

- Whether #115 starts with a hash for block 0. If it does not, `BLOCKHASH(0)` in blocks 1 to 256 is the hash of `0`,
  as `hl-node` now answers.
- NUMBER above 64 bits: #115 asks for the last u64 when the operand is above it. `hl-node` has 64-bit block numbers.
- The malloc and free calls of the provider are stand-ins.

## Reproduce

```sh
python3 -B research/work-items/RE-012-i11361-block-hash-miss/verify.py | diff research/work-items/RE-012-i11361-block-hash-miss/observations.txt -
cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml --test evm_simulation_context
cargo test --offline --locked --manifest-path src/evm/Cargo.toml --lib block_hash
bash research/work-items/RE-012-i11361-block-hash-miss/controls.sh
```

`verify.py` rejects three one-byte changes to the target, `controls.sh` three faults in the Rust code. Results are in
`offline.log`.
