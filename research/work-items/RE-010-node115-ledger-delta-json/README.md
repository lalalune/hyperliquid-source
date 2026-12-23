# RE-010 node 115: LedgerDelta JSON writer

Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component exchange (ledger updates), from the foundation-7 queue.

Status: **two windows matched, relocation-qualified (6,545 bytes, 5,646 raw-equal).** Both complete `.text` FDEs equal the
post-ThinLTO bytes of the authored serde model in [harness](harness/src/lib.rs) (rustc 1.95.0) outside 234 relocation fields.
No behavior, type-identity or callback gate is claimed.

| FDE | Bytes | Function |
| --- | ---: | --- |
| `0x53d2ff0..0x53d486c` | 6,268 | `<LedgerDelta as Serialize>::serialize::<&mut serde_json::Serializer<&mut Vec<u8>>>` |
| `0x53d4870..0x53d4985` | 277 | `<GasAuctionDetails as Serialize>::serialize::<TaggedSerializer<..>>`, the payload of variants 19 and 20 |

## Observations

- The one direct caller is the map-entry writer `0x509edf0` (call at `0x509eeaa`). The first word of the value selects one of
  25 cells of the table at `0x9237b4`; every cell reaches an instruction of this function. Words that are not a tag select
  cell 21, whose first field is a string capacity.
- Two arms pass the literal type name `LedgerDelta` and the variant names `DeployGasAuction` and `GossipPriorityGasAuction` to
  serde's tagged serializer. The others write `{"type":<name>` and then the fields, in this order and at these offsets.

| Index | `type` | Fields in written order, with their offset in the value |
| ---: | --- | --- |
| 0 | `withdraw` | usdc +0x8, nonce +0x10, fee +0x18 |
| 1 | `deposit` | usdc +0x8 |
| 2 | `welcomeBonus` | usdc +0x8 |
| 3 | `vaultCreate` | vault +0x18, usdc +0x8, fee +0x10 |
| 4 | `vaultDeposit` | vault +0x10, usdc +0x8 |
| 5 | `vaultWithdraw` | vault +0x30, user +0x44, requestedUsd +0x8, commission +0x10, closingCost +0x18, basis +0x20, netWithdrawnUsd +0x28 |
| 6 | `vaultDistribution` | vault +0x10, usdc +0x8 |
| 7 | `vaultLeaderCommission` | user +0x10, usdc +0x8 |
| 8 | `hip3LiquidatorDeposit` | dex +0x8, amount +0x38, token +0x20 |
| 9 | `hip3LiquidatorWithdraw` | dex +0x8, amount +0x38, token +0x20 |
| 10 | `liquidation` | liquidatedNtlPos +0x38, accountValue +0x40, leverageType +0x8, liquidatedPositions +0x20 |
| 11 | `funding` | coin +0x8, usdc +0x20, szi +0x28, fundingRate +0x30, nSamples +0x38 |
| 12 | `internalTransfer` | usdc +0x8, user +0x18, destination +0x2c, fee +0x10 |
| 13 | `accountClassTransfer` | usdc +0x8, toPerp +0x10 |
| 14 | `subAccountTransfer` | usdc +0x8, user +0x10, destination +0x24 |
| 15 | `spotTransfer` | token +0x18, amount +0x48, usdcValue +0x50, user +0x68, destination +0x7c, fee +0x58, nativeTokenFee +0x60, nonce +0x8, feeToken +0x30 |
| 16 | `spotGenesis` | token +0x8, amount +0x20 |
| 17 | `rewardsClaim` | amount +0x20, token +0x8 |
| 18 | `accountActivationGas` | amount +0x20, token +0x8 |
| 19 | `deployGasAuction` | token +0x8, amount +0x20 |
| 20 | `gossipPriorityGasAuction` | token +0x8, amount +0x20 |
| 21 | `send` | user +0x88, destination +0x9c, sourceDex +0x0, destinationDex +0x18, token +0x30, amount +0x60, usdcValue +0x68, fee +0x70, nativeTokenFee +0x78, nonce +0x80, feeToken +0x48 |
| 22 | `cStakingTransfer` | token +0x8, amount +0x20, isDeposit +0x28 |
| 23 | `activateDexAbstraction` | dex +0x8, token +0x20, amount +0x38 |
| 24 | `borrowLend` | token +0x8, operation +0x30, amount +0x20, interestAmount +0x28 |

- Offset 8 in variants 8, 9 and 23 and offset 0 in 21 go through a string writer (`0x509a4c0`) that loads the text before it
  writes the colon; tokens and coins go through another one (`0x506bee0`) that loads it afterwards.
- Operands: 210 fields are `equal` (literals, allocation, callees whose bodies this harness also reproduces, and the jump
  table). 24 are `registered`: calls to `0x506d150` (address entry, 13), `0x506bee0` (token entry, 8), `0x5079ee0` (u64 entry, 2)
  and `0x5115e30` (tagged struct start, 1). Those destinations are registered windows; the harness's own callee bodies
  there have other lengths, so this packet does not reproduce them.
- Controls: 330 one-bit changes and two one-byte shifts of the target are rejected.

## Inferences

- The enum is internally tagged (`tag = "type"`, camelCase). Field names, order, widths and offsets come from the target; the
  Rust names of the field types are ours. Amounts are 8-byte values written as text by `0x507efc0`; the scale is not visible here.
  The unit variants of `operation` are placeholders: only its offset and entry writer (`0x507d4f0`) are used by this function.
- `vault` fields and `user`/`destination` fields are different Rust types that write the same text. With one type, LLVM merges
  the call at +0x98a into the one at +0xfa4 (6,263 bytes, one instruction short); with two types both calls stay.
- Five field helpers (`coin`, `nSamples`, `liquidatedPositions`, `nonce` as an option, `operation`) stay out of line because each has
  a single key in its codegen unit. The harness needs second keys for the plain u64 and the vault address; what the node's
  other users of those helpers are is unknown.

## Negative results

- With derived structs that reuse the field types under other keys, those five helpers inline: 6,378 bytes.
- Without a second key for the u64 field, its helper also leaves the function: 6,217 bytes. Without one for the vault address:
  6,208 bytes.

## Reproduce

Linux x86-64, rustc 1.95.0, cached locked dependencies. Objects are compared statically; nothing is run.

```sh
p=research/work-items/RE-010-node115-ledger-delta-json
bash $p/build.sh work/ledger-delta
python3 -B $p/packet.py $p --rebuild --objects work/ledger-delta/objects
python3 -B $p/packet.py $p --check | cmp - $p/offline.log
(cd $p && sha256sum -c MANIFEST.sha256)
```

[packet.py](packet.py) is the shared matcher plus two checks: it solves a compiled jump table against the node's words, and it
compares panic Locations of dependencies by crate, file, line and column (none occur in these two functions).

## Remaining gaps

The readers of this enum, the address, token and u64 entry writers in this build, and the producers of each variant.

Registry note (2026-12-23). RE-010-i3919-gas-auction-entry registers `0x53d4870`; this packet registers `0x53d2ff0` only.
The check reads the second record through that window, which must have the same extent, target body and component.
