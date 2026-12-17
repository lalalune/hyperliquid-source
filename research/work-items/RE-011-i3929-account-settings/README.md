# Settings of an account in node #115, and in blocks of `hl-node`

Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static reading only. The target was not run.
[`RE-010-node115-evm-handlers`](../RE-010-node115-evm-handlers/README.md) and
[`RE-010-display-name-path-115`](../RE-010-display-name-path-115/README.md) recovered the
handlers of `evmUserModify` and `setDisplayName`. This packet adds who reads the first
setting, and the body of the dusting switch.

## Observed in the target

**`eth_usingBigBlocks` is about one account.** `0x2a38440` finds the row of the address in
the request (`0x2c68e80`) and answers with the byte at `+0x1c`. An address without a row
gets a static one, which `0x3d1ea50` fills, with 0 in that byte. Without an address the
error is -32602 with `No more params`.

**`evmUserModify` writes that byte.** `0x2c1d590` gives `0x92` if the byte at `+0x42ad` of
the exchange is 0. If not, it writes the choice at `+0x1c` of the row of the user, and
makes the row if there is none.

That both use one table is inferred. The row is `0x38` bytes with its key in both, and the
row made by the writer (`0x2424400`) has the same constant `0xf6401a` at `+0x10` as the
static one. The tables are at `+0x3ff8` and `+0x4b68`. The difference of `0xb70` is the one
between the two layouts of the exchange in other packets.

**`spotUser` with `toggleSpotDusting`** (`0x2ceb570`) gives `0x1c` for an address in the
table at `+0xa18`, and `0x108` if spot sends are off. Then it adds the user to the set at
`+0x648`, or removes it. `0x147` if the user is already out, `0x148` if not.

**`setDisplayName`** gives `0x158` for a name of more than 100 bytes (`0x2c0890a`). The
core `0x2c76380` then gives `0xe2` above 20, `0xe3` below 3 and `0xe4` for a name in use,
also by the same user. An empty name removes the old one.

## In `hl-node`

Blocks can carry the three actions. `eth_usingBigBlocks` ignored its parameters and
answered with the lane of the local block, so every account got the same answer. It now
reads the address and the choice of that account. The lane is still what `/health` and the
block gas limit use.

The accounts with big blocks and the names are a new last section of `ledgers.bin`. It is
left out when empty, so earlier checkpoints are read as before. The dusting set was already
stored.

## Limits

- Not stored, so never a reason to refuse here: the switches at `+0x42ad` and `+0x42ac`, the
  table at `+0xa18`, and the addresses that get `0x120`.
- Nothing acts on the choices yet. No EVM transaction is put in a lane by its sender, and
  there is no dusting.
- `eth_usingBigBlocks` with a JSON object as `params` is an error here. #115 reads an
  object, and the name of its field was not looked up.
- An address of `null` is reported as missing. What #115 says was not read.

## Evidence

Change types: non-ui

Proof of change: [`check.py`](check.py) checks the anchors in the target, and that each
rejects a changed byte. Before this change `plan` had no arm for these actions, which
refuses the block.

Runtime logs: [`offline.log`](offline.log) has the output of the commands below, and
deliberate faults in the source that each fail a test.

```
python3 research/work-items/RE-011-i3929-account-settings/check.py
cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --lib --test account_settings
```
