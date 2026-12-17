# RE-005 · Scalar L1 action bodies and signing maps

The target is Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base commit `043140db1f03cf49f10d462436a5f385ad28abb3`. The bounded
question is how 39 Agent actions become MessagePack signing bytes when
the enclosing record uses compact arrays or human-readable data.

## Native reads and output

The [serializer arm table](../RE-010-action-serialize-tag-dispatch-115/arms.tsv)
selects each call from 0x2bce570. [layouts.tsv](layouts.tsv) lists the
arm, callee FDE bounds, inferred layout in wire order and observed
case 7 reads as decimal offset/width pairs. Offset zero is eight bytes
after the Action tag. Layout letters and native inputs are defined in
[bodies.py](bodies.py). The string fields borrow synthetic UTF-8 data.

[actions.tsv](actions.tsv) contains 297 inputs with both compact and
named outputs and both recovery digests. [changed.tsv](changed.tsv)
changes each of 89 fields separately from case 7 and records the new
map. Negative and positive controls cover signed fixint and all integer
width transitions for `updateIsolatedMargin.ntli`, including i64 limits.
The two flags on `vaultModify` can vary independently. The four
borrow/lend operations, five abstraction values and two role strings
follow their native discriminants.

- The three arms for noop, claimRewards and agentEnableDexAbstraction
  call 0x2610750 and emit a one-entry map even in compact mode.
  ReassessFees emits a one-element array in compact mode.
- Absent maxUsdcFee, scheduleCancel time and reserveRequestWeight
  destination reduce the field count. For validatorL1Status v,
  subAccountModify name, SystemBole wei, SystemSendAsset's three optional
  fields and gossipPriorityBid maxGas the writer retains a nil slot.
- In both struct modes the human-readable flag produced identical bytes
  on case zero for every selected arm. This observation does not extend
  to actions carrying EVM byte strings.

## Recovery and implementation

The [instruction model](../RE-005-node115-action-signing/verify.py)
loads the authenticated ELF as data. It follows 0x36c2050 and 0x36c3180
and records the digest at the modeled 0x1536a90 boundary. Each of 594
calls produced success tag 0x1a2 with a synthetic recovered address.
The first Keccak input must be the named map followed by big-endian
nonce 0x0123456789abcdef and the absent vault marker. There is no
expiry. The payload route also prefixes a three-element array header
and the two addresses in order, bytes 21–40 and 41–60 in prefixed
lowercase hex. Both routes use chain selector 3. The earlier
[nonce controls](../RE-005-node115-action-signing/agent-asset.tsv)
distinguish standalone from payload checks for index 81.

The Rust implementation is in `src/action-wire/src/user.rs` and
`user/{l1,msgpack,named}.rs`. The tests in `tests/l1_bodies.rs` check
both encodings, two digest APIs, individual changes, every proper
prefix, nonminimal numbers, omission, nil and incorrect scalar types.
`tests/signed_envelopes.rs` checks the conversion to a named binary
signing map against the [full envelope observations](../RE-005-node115-signed-envelope/envelopes.tsv).
This adds 39 scalar actions to the 20 user schemas and EvmRawTx across
all four mode combinations. Conversion fails on unknown schemas.
These are canonical output readers. The native parser's acceptance of
malformed input, execution authorization, writer failure behavior and
whole-component identity remain open. No captured process, keys or
network were used.

## Reproduction

From the repository root, run the following offline commands. The first
regenerates in memory and checks all three tables. Use `--write` only
to replace them. [validation.txt](validation.txt) records the successful
checks, tool versions and build warnings by count.

```sh
python3 -B research/work-items/RE-005-node115-l1-action-bodies/bodies.py
cargo test --offline --locked --manifest-path src/action-wire/Cargo.toml
cargo clippy --offline --locked --manifest-path src/action-wire/Cargo.toml --all-targets -- -D warnings
```
