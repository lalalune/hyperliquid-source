# RE-010 · Which body does the node write for each action?

Target Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Part of #3912.

Question: when #115 writes an action into a signed action body, which of the
[three forms](../RE-010-i3912-signed-action-body-forms/README.md) does it use, and does the local code read every one of
them back to the action that was signed? The local bundle reader took only named maps for selector 0.

## Observations

The writer 0x36c5720 (known from [RE-009-node115-abci-action-payload](../RE-009-node115-abci-action-payload/README.md))
was run for all 92 action names.

- An order becomes selector 1 and the compact order (0x37b97a0).
- A multiSig becomes selector 2 and an array of five: chain ID text, user text, signature arrays, outer signer text and a
  binary value that holds the whole body of the inner action, selector included (0x3d37e80).
- Each of the other 90 becomes selector 0 and MessagePack. 78 are arrays with the type name first. 12 stay maps:
  CSignerAction, CValidatorAction, VoteGlobalAction, activateOutcomeDeployer, agentEnableDexAbstraction, claimRewards,
  noop, perpDeploy, spotDeploy, spotUser, userOutcome and validatorL1Vote. Structs inside these are arrays.

The body reader 0x38d96c0 adds these rules for selector 0.

- A price, size or trigger price of 2^63 - 1, a grouping p above 100,000,000 and a leverage of 0 are refused (0xc0).
- `amount` of borrowLend, `usingBigBlocks` of evmUserModify and both halves of a `pxs` element of SetGlobalAction can be nil.
- 12 arrays are maps: they are sorted by key and a repeated key is refused. 5 are sets: they are sorted and a repeated
  element is dropped. 16 are lists. [order.tsv](order.tsv) names them. The signer hashes the sorted form, so a client
  that signs another order signs a different message.

## Method and checks

[verify.py](verify.py) runs the pinned file with the harness of the packet above. Each input is a named action from the
corpus of another packet. The Action that 0x38d96c0 returns goes to 0x36c5720 and to the named serializer 0x2bce570. The
written body is read again and must have the same named form. [vectors.tsv](vectors.tsv) has 820 inputs, 805 of them
accepted, with `=` where the named form equals the input. [order.py](order.py) reverses each array and repeats an element.

`SignedBody::write` in action-wire writes the forms, and `SignedBody::named` gives the signed form of any of them with the
three limits. `tests/written_bodies_115.rs` compares both for all 805 written bodies, and the reading of each input that
is already in the signed form. hl-node reads bundles through `SignedBody::named`.

## Unknowns and limits

- Inputs in another spelling (binary addresses, `f: false`, amounts with trailing zeros, unsorted maps) are read by #115
  and rewritten. The local readers refuse most of these and do not sort the arrays in order.tsv. #115 itself never
  writes them.
- What execution does with a nil `usingBigBlocks` is not known. hl-node stops at such a block.
- 0x36c5720 has no byte-equal rebuild. Nothing is registered.

```sh
python3 -B research/work-items/RE-010-i3912-written-action-bodies/verify.py
python3 -B research/work-items/RE-010-i3912-written-action-bodies/order.py
cargo test --offline --locked --manifest-path src/action-wire/Cargo.toml --test written_bodies_115
```
