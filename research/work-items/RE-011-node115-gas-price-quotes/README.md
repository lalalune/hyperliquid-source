# Gas-price responses from the two EVM block lanes

RE-011, node #115, Linux x86-64. SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Base `e1a6cc9d0d4ea8036c929ef5d640857e99dff502`. The ordinary and big-block methods on a fresh source node both emitted one billion wei. The registered callbacks in the captured file use a floor of 100,000,000 wei.

The two registrations select separate descriptors. Their callbacks reach `0x2a2f0d0` and `0x2a25e50`, respectively. Both return outer tag 3 and a payload qword. In the first callback the state pointer at +0xb00 leads to a tag at +0x3b40. In the second it leads to +0x3ef0. If the tag is not 1, the callback returns the floor. For tag 1, the register inputs (RDI gas used, RSI gas limit, RDX parent base fee) come respectively from +0x3d70/+0x3d68/+0x3b48 or +0x4120/+0x4118/+0x3ef8. Both timing paths use the same fields, arithmetic helper and floor. The interpretations of those three fields follow the arithmetic and comparison with Alloy. These offsets are relative to the captured state object, not serialized header offsets.

At `0x143e6d0` the parent gas limit is divided by 2. A zero target or gas used equal to target returns the old fee. For a difference in either direction, the helper multiplies the unsigned distance by the fee in 128 bits and divides by eight times the target. The upward branch takes a minimum change of one before narrowing and checks the addition. The downward branch saturates at zero. Each caller then selects the unsigned maximum of the result and 100,000,000. The reconstructed component returns `None` for the native checked-add failure.

The local engine has no imported EVM parent header for either lane. Its normal HTTP methods now emit the native absent-parent price. The component also accepts actual parent fields separately so the present-parent calculation can be reproduced without substituting a made-up header. Header ingestion, persistence and live RPC behavior remain open.

Run from the checkout with Capstone 5.0.7 and Rust 1.95:

```sh
python3 -B research/work-items/RE-011-node115-gas-price-quotes/verify.py
cargo test --locked --offline --manifest-path src/evm-rpc/Cargo.toml
cargo test --locked --offline --manifest-path src/hl-node/Cargo.toml --lib gas_price_without_an_evm_header_uses_the_rpc_floor
```

The [raw output](offline-log.txt) includes a pre-fix request through the local JSON-RPC handler, both repaired responses and a separate arithmetic comparison. To repeat that comparison with an offline cache of alloy-eips 1.8.3, create a temporary Cargo package with dependencies `alloy-eips = {version = "=1.8.3", default-features = false}` and `evm-rpc = {path = "<checkout>/src/evm-rpc"}`, copy [reference.rs](reference.rs) to its `src/main.rs`, then run `cargo run --offline`. The public library serves as an independent calculation on ordinary parents. The zero-target and checked-overflow cases come from the #115 disassembly. No captured executable ran.

Prior work includes [#834](https://github.com/lalalune/hyperliquid-source/pull/834) on the older #94 transfer path and [#4370](https://github.com/lalalune/hyperliquid-source/pull/4370) on the GASPRICE opcode. Neither supplies the #115 RPC state-field or method binding.
