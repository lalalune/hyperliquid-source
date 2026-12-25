# RE-011 #3922 named block number dispatch

Component evm-rpc on Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base `7f21f18d2f99514a8d8d5c84635931ecb883bada`. Independent MIT Rust
in src/evm-rpc/src/handlers.rs and tests/block_number_siblings_115.rs.

## Evidence

Change types: non-ui

Proof of change: The parent ownership replay verifies the poll calls at ELF VAs
0x2d0a46b and 0x2d05182 via wrappers 0x1d73b60 and 0x1d735d0 to FDEs
[0x1f92200,0x1f927f6) and [0x1e94260,0x1e94856) respectively. See parent
observations.json and sibling RE-011-i3922-evm-rpc-ownership-number-visitor.
target.log shows both six-byte key guards (little-endian “numb” and “er”),
unknown-value skips to 0x1d75560, presence checks against sentinel 6 and
calls to 0x26e9e00. Hence route exactly one decoded number through the
existing selector read for eth_getBlockTransactionCountByNumber and
eth_getSystemTxsByBlockNumber. The server previously rejected every object
on both routes, including latest for a block holding one transaction.

Test results: Run from root on Linux x86-64 with the tool versions and lock
digest in target.log. For the before case add only the test diff to the base.
For after include handlers.rs. The same command gives 4 passed and 1 failed
before, 5 passed after. Ten named vs positional comparisons cover head, genesis,
pending, explicit height and absent height with ignored nested values and an
escaped key. Fourteen invalid cases cover duplicate decoded keys, spelling,
missing keys and bad values. The parent replay also corrupts call displacements
and key bytes in memory.

Runtime logs: tests.log and target.log are offline excerpts. No target execution.

## Reproduce

~~~sh
p=research/work-items/RE-011-i3922-evm-rpc-ownership-count-map/named-number-dispatch
bash "$p/replay.sh" | diff - "$p/target.log"
cargo test --offline --locked --manifest-path src/evm-rpc/Cargo.toml --test block_number_siblings_115
~~~

## Limits

The positional response is a local integration control. The target establishes
field selection independently. Exact error data, malformed JSON precedence,
backend equivalence, compiler output, relocations and whole ELF remain open.
No masks, window registrations or gate changes. Next check the sibling hash
visitors and their fixed byte array arm.
