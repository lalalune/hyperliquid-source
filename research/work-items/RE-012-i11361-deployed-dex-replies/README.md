# `/info` replies of #115 about DEXes that `perpDeploy` created

- Work item / component: RE-012, issue #11361, `node`.
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Builds on [RE-012-i11361-main-perp-dexs](../RE-012-i11361-main-perp-dexs/README.md) and
  [RE-012-i11361-main-perp-dex-limits](../RE-012-i11361-main-perp-dex-limits/README.md), which cover Main and leave the
  created DEXes open, on [RE-015-i3921-info-reply-bytes-115](../RE-015-i3921-info-reply-bytes-115/README.md) for the
  reply writers, and on [RE-007-i3920-node-deployment](../RE-007-i3920-node-deployment/README.md), which runs signed
  deployments in `hl-node`.
- Acceptance criterion: a request is answered from synchronized state, also for a DEX that is not the default, or refused
  exactly as #115 refuses it.

## The difference

`hl-node` creates DEXes from signed blocks, but its `/info` still knew Main only. After such a block `perpDexs` was
`[null]`, and every request that names the DEX got the 500 `null` with which #115 refuses an unknown name.

## Observations

`verify.py` reads the ELF as data and never executes it. It lays out registry rows (0x510 bytes), schema boxes and
funding rows (0x200 bytes) and interprets the collector `0x294b8d0` with the projection `0x2f14cd0`, the reader
`0x297b8c0` with the lookup `0x446af70`, and the writer behind `0x2f00c30`. `observations.txt` has the ten cases.

- **The collector tests one word of a row, the Main sentinel at +0x378.** A DEX that is disabled or halted stays in the
  list, and the lookup by name still finds it.
- From the schema box (row +0x4a0): name, full name, deployer (+0x70), oracle updater (+0x84), fee recipient (+0x99),
  caps (+0x30), sub-deployers (+0x50).
- **The caps have the order of the coin names**, not of the assets: they are collected in a map with the name as its key
  (`0x2eeb760`, `0x2eeda60`). An asset that the DEX does not have gives the empty name, and of two such caps the later stays.
- The three funding members come from the maps of the funding row (state +0x4638) at +0x60 (multiplier), +0xa8 (interest
  rate) and +0xf0 (clamp). They list only what an action wrote, not the defaults. In a new DEX they are empty: that is the
  row the interpreted constructor made in [RE-007-i3920-dex-creation-success](../RE-007-i3920-dex-creation-success/README.md).
  In `hl-node` the actions of [RE-007-i3920-set-funding-values](../RE-007-i3920-set-funding-values/README.md) fill them.
- `perpDexLimits` takes the words +0x478, +0x480 and +0x488. **Cap and transfer are divided by 10^6, `oiSzCapPerPerp` is
  not** (`0x297ba69`).

## Implementation

[deployed_dexs.rs](../../../src/hl-node/src/http_server/deployed_dexs.rs) projects the rows of the deployment ledger and
gives their names and coins to the refusals. For a created DEX `openOrders` and `frontendOpenOrders` are `[]`, since
`hl-node` runs no trades there. `perpAnnotation` is `null` for a coin that has no annotation
([RE-007-i3920-set-perp-annotation](../RE-007-i3920-set-perp-annotation/README.md)).

`perpsAtOpenInterestCap` is in [its own packet](../RE-012-i11361-capped-perps/README.md). `meta`, `clearinghouseState`,
`subAccounts`, `perpDexStatus`, `marginTable` and `activeAssetData` for such a DEX, and `allPerpMetas` when there is
one, are not reconstructed. They give the local 500 with
an error text, not the `null` of #115 and not a reply about Main.

## Checks

`python3 -B verify.py` prints `observations.txt`, compares `vectors.json` and rejects five one-byte changes to the target.
`src/hl-node/src/engine/deployment_tests/info.rs` compares the text of the ten cases, and
sends requests after five signed deployments, before and after a restart. `controls.sh` puts seven faults into the Rust
code; the tests reject each (`offline.log`).

## Limitations

- Served in the interpreter: allocator, `memcpy`, `memset`, `memcmp`, `bcmp`. `movhpd` to memory is decoded in the packet.
- Inferred: `[]` for the orders of a created DEX follows from the reader for one DEX (`0x2b7c55e`) and from the absence of
  trades; it was not interpreted here. That a disabled or halted DEX is not skipped is read from the instructions.
- The collector is called with an array of rows; the closure around it is in the older packets.
- A cap above 2^53 is rounded to a double, as in #115.
- No byte window and no progress gate.
