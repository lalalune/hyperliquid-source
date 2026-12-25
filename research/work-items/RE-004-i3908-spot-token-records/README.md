# RE-004 #3908 · spotDeploy arms that store a record of a token or deployer

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF VAs.
Static work: the bodies run in the interpreter of earlier packets, never as a program.

`requestEvmContract`, `setTokenAnnotation` and `setDeployerLabel` are arms of the handler `0x2948700`.
[emulate.py](emulate.py) runs the handler with 1,859 inputs; [cases.tsv](cases.tsv) has each outcome and the
stored rows before and after. The shared checks (token exists, sender deployed it) are those of
[RE-004-i3908-spot-token-switches](../RE-004-i3908-spot-token-switches/).

## Observations

| arm | code | checks in order | stores |
| --- | --- | --- | --- |
| `requestEvmContract` | `0x2948dce`, `0x2c54260` | chain 3 with exchange `+0x37d9` = 0: `0x91`; any token has this contract; the token has a contract; decimals outside -2 to 18 | exchange `+0x5f0`: (address, i8) by token (`0x2dc8290`) |
| `setTokenAnnotation` | `0x2948e1c`, `0x2c543a0` | text limits `0x3be2390`: `0x158`; less than a day since the last change (`0x3c4a4b4`) | token row `+0x80`, time at `+0xe0` |
| `setDeployerLabel` | `0x2948dfc`, `0x2c55890` | over 100 bytes: `0x158`; name status `0x446ab10`; name in use (`0x446a8e0`); sender has a label | exchange `+0x2b0` |

- Refusals without a tag above are `0xee` with a text; `cases.tsv` has them.
- A second `requestEvmContract` replaces the first. The search for the address includes the token itself,
  so its own contract gives "Address is already used as EVM contract", not "evm contract already set".
- `+0x37d9` is written by a global vote (`0x28d0019`).
- Limits of an annotation: category 15 bytes, description 400, display name 9, two keywords of 10.
  A change exactly 86,400 s after the last one passes.
- A label has 2 to 4 lower case letters without a canonical name in it. Names in use are "spot", the DEX names,
  the names at `+0x218` and the other labels. That test precedes the one for a label of the sender.

Earlier packets compare the bytes of some of these bodies without running them
(`RE-004-token-annotation-115`, `RE-010-i3924-label-*`).

## In hl-node

- `DeployGate::store_record` (`src/hl-node/src/spot_deploy.rs`) has the three arms and `TokenRecords` their
  stores. `spot_token_actions.rs` runs them in signed blocks. A new DEX may not take a label either.
- The checkpoint has the records behind the freeze sets. A checkpoint with freeze sets only is read as before.
- `/info` `tokenAnnotation` and `tokenConciseAnnotations` answer from the records. A token of an outcome shows
  none ([RE-015-i3921-token-annotation-115](../RE-015-i3921-token-annotation-115/)).
- Without known records (`SpotMarketInputs::records` is `None`), a block with an arm that passes the shared
  checks is refused. So is a new label while the deployer of an earlier one is unknown.

## Controls

- `records_as_0x2948700` replays all 1,859 rows: outcome and stored rows are equal.
- `engine/deployment_tests/token_records.rs` runs signed local blocks with restarts from disk.
- `emulate.py --self-test` patches one byte in each of 13 checks; each patch changes rows.
- 17 Rust mutations ([mutations.sh](mutations.sh)). Output in [offline.log](offline.log).

## Not established

- No reply shows the requested contracts or the labels in `hl-node`, and `finalizeEvmContract`, which uses the request,
  is not run.
- The switch `+0x37d9` is an input: the vote that writes it is not run in blocks.
- The state of each case is constructed. No recorded #115 block was replayed.
- Every body is run, not compared as a build: no byte window or gate changes.

```sh
python3 research/work-items/RE-004-i3908-spot-token-records/verify.py
```
