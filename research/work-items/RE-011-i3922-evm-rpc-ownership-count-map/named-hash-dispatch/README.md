# RE-011 #3922 named hash request dispatch

Component evm-rpc, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `b7df6f8cd50ce262014d5c6e46b8bdc03660588e`. Independent MIT Rust in
src/evm-rpc/src/handlers.rs and src/evm-rpc/tests/block_number_siblings_115.rs.

## Evidence

Change types: non-ui

Proof of change: The parent replay authenticates the ELF and checks the
poll to object wrapper to visitor calls and actual .eh_frame extents.
The following are original ELF virtual addresses. Each visitor spans 1813 bytes.

| Method | Poll call | Wrapper | Visitor | Map value call |
| --- | --- | --- | --- | --- |
| eth_getBlockTransactionCountByHash | 0x2d03ddc | 0x1d75110 | 0x1ec4460 | 0x1ec47b5 |
| eth_getSystemTxsByBlockHash | 0x2d0e159 | 0x1d75000 | 0x1e6e3c0 | 0x1e6e715 |
| eth_getTransactionByHash | 0x2d0b71e | 0x1d733a0 | 0x1e74760 | 0x1e74ab5 |
| eth_getTransactionReceipt | 0x2d09b1e | 0x1d73da0 | 0x1f16510 | 0x1f16865 |

target.log retains selected instruction bytes from all four complete FDE
disassemblies. The length comparison starts at visitor+0x23f with a REX.W
prefix (the parent's isolated +0x240 anchor omits this prefix). Length four
and little-endian 0x68736168 select hash. Other fields go to 0x1d75560.
The flag at rsp+0x2c starts clear, guards against a second match before
0x298e150, is set on success and tested at map end. The Rust dispatch now
requires one such decoded field and shares the positional read. This is
an inference from those branches for already parsed JSON objects.

Test results: Before, the new named_hash_visitors test failed on the first
known block with -32602 instead of count 0x1. After, all seven sibling
tests pass. Twelve comparisons cover a block, a transaction and an unknown
hash across four routes with ignored nested fields and an escaped key.
Twenty-eight invalid cases cover spelling, duplicate decoded keys, missing
fields, null, short and long values. The parent checks mutated keys and calls.

Runtime logs: target.log and tests.log contain offline excerpts only.

## Reproduce

From repository root with the toolchain and Cargo.lock in target.log,
run the following. For the before result apply just the test change to
the base in an isolated copy and run the dev command with
`--test block_number_siblings_115`.

~~~sh
p=research/work-items/RE-011-i3922-evm-rpc-ownership-count-map/named-hash-dispatch
bash "$p/replay.sh" | diff - "$p/target.log"
for profile in dev release; do
    cargo test --offline --locked --manifest-path src/evm-rpc/Cargo.toml --profile "$profile"
done
~~~

## Limits

Response equality uses the local fixture backend. Receipt lookups here miss.
The target supplies the key and presence rules. Error payloads, malformed
input precedence, full helper behavior, compiled identity, relocation and
whole ELF closure remain open. No masks, window registration or progress
gate requested. Next investigate the array arm of 0x298e150.
