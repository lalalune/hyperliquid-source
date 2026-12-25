# RE-012 #3927: what sets `initial_height`

- Issue: #3927 (node-runtime)
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Claim status: observation, re-derived from the target bytes by `verify.py`, except where marked
- Scope included: the code that changes the context field `+0x10` of the ABCI state, which `visor_abci_state.json` shows as
  `initial_height`
- Scope excluded: the startup of `hl-node` on a frozen state, and the helpers that the same code calls

## Reproduce

    python3 research/work-items/RE-012-i3927-initial-height/verify.py

## Result

`initial_height` is the height at which the current hardfork began. This explains why the state readers also accept
the name `hardfork_height` for it ([RE-009-abci-binary-context-115](../RE-009-abci-binary-context-115/README.md)). It is
stored with the state, and #115 changes it when it starts, in three copies of the same code:

| Function | When | Reached from |
| --- | --- | --- |
| `0x2adce40` | the loaded local state is frozen | the startup helpers `0x2b41b70` and `0x2af45f0` |
| `0x2cc1120` | the same | the startup future `0x2cbbbe0` |
| `0x3c12800` | always, after a state of a requested height is loaded | `0x2b41b70` |

"Frozen" is: there is a scheduled freeze height and it equals the height of the state. The first two then print a warning,
`applying hardfork to frozen local abci_state`, with the height. A freeze height below the state's height is a panic,
`assertion failed: freeze_height >= self.locus.context.height()`. A higher or absent one leaves the state as it is.

The code does this to the state:

| Field | New value |
| --- | --- |
| `+0x10` `initial_height` | the height, `+0x28` |
| `+0x18` `hardfork_version` | one more, saturating |
| `+0x20` round of the hardfork | the round, `+0x30` |
| `+0x10e8` scheduled freeze height | none |
| `+0xdf0`, `+0xef8` | the round |
| `+0x3e28`, `+0x3ee0`, `+0x39b0` | reset to 0, 0 and the byte 2 |

It also calls two helpers with `+0xd88`, and one each with `+0xed8` and `+0x40c0`, which are not described here.

So a freeze ends a hardfork version, and the restart of the node begins the next one. The startup check `0x595b060`
([RE-001-i11358-w21-startup-metadata-gate](../RE-001-i11358-w21-startup-metadata-gate/README.md)) requires the state to have
exactly the expected version. Inference: that is how a node with the old release is kept from going on after a freeze.

## Comparison with hl-node

`hl-node` writes `initial_height` 0. That agrees with #115 for a chain that starts at 0 and has not been through a hardfork.
After a freeze it does not agree: `hl-node` loads a frozen state unchanged and stays frozen. Nothing in `hl-node` changes here.

## Limits

- The three copies were found through their store of the byte 2 to `+0x39b0`
  ([RE-008-simulate-panic-height-115](../RE-008-simulate-panic-height-115/README.md)) and a search of 46 functions that use at least two
  of ten offsets of the state box. A function that writes `+0x10` through another pointer would not be found.
- A state that comes from a peer or a file brings its own `initial_height`.
- `verify.py` reads each block as a straight line; it refuses a branch in it. It rejects five changed copies.
- No byte window is added, and no gate of `node-runtime` changes.

Next: let `hl-node` store the version and the initial height with its checkpoint, apply this step to a frozen state, and then
compare the version with its own.
