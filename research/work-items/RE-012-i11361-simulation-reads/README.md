# RE-012-i11361-simulation-reads: what the read precompiles find in eth_call and eth_estimateGas

- Component ID: RE-012 `hl-node` APIs on synchronized state ([#11361](https://github.com/lalalune/hyperliquid-source/issues/11361)).
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: based on `origin/main` `60ff6e4c09`. The callbacks `0x0801`,
  `0x0803` and `0x0805` were matched byte for byte in
  [batch 6](../RE-011-node115-evm-identity-batch-6/README.md) and
  [batch 2](../RE-011-node115-evm-identity-batch-2/README.md).
- Claim status: observation for `observations.txt` and `vectors.tsv`; inference where labelled.
- Scope included: the read context of both methods, the four callbacks `0x0801`, `0x0803`, `0x0805`
  and `0x0809` on small states, the same replies in `hl-node`.
- Scope excluded: the other 17 read precompiles and every progress gate. No byte window is registered.

## Question

During `eth_call`, `hl-node` answered only `0x0809` and let every other read precompile fail. Which
state do they see in #115, and what do they return?

## Observations

**Context.** `eth_call` (`0x2a098b0`) and `eth_estimateGas` (`0x2a07040`) give the environment builder
`0x433dc40` the same ten addresses inside the state of the node. The builder puts them in the read
context at +0x1b0 of its result, and the executor `0x2962aa0` gets it unchanged. So a simulation reads
the current state, not a copy of an earlier block:

| Context | Node state | Used by |
| --- | --- | --- |
| +0x08 | +0x1330, DEXes | `0x0803`, first DEX |
| +0x10 | +0x80, spot | `0x0801` |
| +0x20 | +0x18f8, staking | `0x0805` |
| +0x30 | +0x0, height at +0x28 | `0x0809` |
| +0x38 | +0x4dc0, disabled precompiles | the dispatcher |
| +0x40 | +0x14d8, users | `0x0810` |

**Replies.** `vectors.tsv` has 178 calls on six states and at the gas limits.

- `0x0801` (`0x38e4880`): total, hold and entry notional. An unknown user or a token without a balance
  gives three zeros. A token number not below the count of tokens fails with `Invalid token`.
- `0x0803` (`0x38df640`): the withdrawable amount `0x446bdd0` of the first DEX.
- `0x0805` (`0x38e7c90`, `0x3c3ae00`): delegated wei, free wei minus pending wei (0 if that is
  negative), pending wei, count of pending withdrawals. Delegated is 0 if the sum exceeds 64 bits.
- `0x0809` (`0x38e3b40`): the height. It ignores its input but charges for it.

## Implementation and checks

`src/hl-node/src/engine/read_precompiles.rs` answers the four from the ledgers of the engine. Its unit
test compares all 178 calls, except the height, which is the engine's own.
`simulations_read_the_core_state` in `src/hl-node/tests/evm_simulation_context.rs` calls them over
loopback HTTP, directly and from a contract.

If a simulation uses a read that `hl-node` has no state for, the request now ends with -32000. Before,
the precompile failed inside the simulation, so a contract could return a wrong result.

```sh
p=research/work-items/RE-012-i11361-simulation-reads
python3 -B $p/verify.py | diff -u $p/observations.txt -
CARGO_TARGET_DIR=work/target cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml | cat
bash $p/controls.sh
```

`verify.py` rejects four one-byte changes to the target and `controls.sh` rejects four source faults.
`offline.log` holds the results.

## Limitations

- `0x446bdd0` is a hook in `verify.py`; [an earlier packet](../RE-010-node115-vault-capacity-e2e/README.md)
  ran it whole. The states have one user each, in B-tree leaves; other table shapes were not run.
- `hl-node` answers -32000 for outcome assets of `0x0801`. Since this packet it answers more of the other
  precompiles. [RE-011-i3918-node-state-reads](../RE-011-i3918-node-state-reads/README.md) has them, and
  what is still not answered.
- `hl-node` does not keep the set of disabled precompiles, so it never refuses one for that reason.
- Inference: the names of the tables, from
  [the state encoder](../RE-009-state-encoder-layout-115/README.md) shifted by 0xb70.
