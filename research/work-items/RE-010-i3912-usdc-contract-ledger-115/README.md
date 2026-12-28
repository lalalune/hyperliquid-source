# RE-010 #3912 · BB(l) in the block ledger

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 2f09b54e4b5, synced to e1b74d61668. Offline, synthetic state only.
No captured program ran.

## Which proposal updates the initial USDC balance?

[verify.py](verify.py) runs 12 MessagePack inputs in the interpreter
from the [USDC votes](../RE-010-i3912-usdc-vote-checkpoint-115/).
At 0x38d96c0 both the map and array form of the inner record give word
95, then 2^63 + 1, then the 20 address bytes. No live heap block remains.
The last-byte control changes only the final byte before the handler
and requires that byte to change in the stored contract.

The interpreter passes each decoded buffer to the
[contract cases](../RE-010-i3912-exchange-receivers-115/contract.tsv).
It checks the result and state at every step. The live eight-byte word
from the setter then goes to the corresponding
[Exchange writer](../RE-009-node115-abci-typed-checkpoint/), field 47,
`initial_usdc_evm_system_balance`. Source offsets come from each
writer's instructions. Other fields use the writer harness placeholders.

| Executor | Setter | Exchange offset | Writer source |
| --- | --- | --- | --- |
| 0x28cd7a0 | 0x2c552f0 | 0x4268 | 0x54814b7 |
| 0x538cd30 | 0x55c8120 | 0x4268 | 0x54814b7 |
| 0x5397b50 | 0x55c86c0 | 0x4dd8 | 0x5482467 |

[contract.log](contract.log) records the inputs, reader outputs and
six SHA-256 values of the concatenated encoded limits. All 684 steps
agree. With an empty token vector and zero initial balance the zero
address succeeds. A nonzero address reaches the unwrap panic in all
three copies. The block adapter returns a block error for this case.

## Ledger checks

The [tests](../../../src/hl-node/src/block_actions/tests/usdc_votes/contract.rs)
use the actual proposal selector and mix both encodings. Each of 114
steps restarts with 70 of 100 stake but no listed signer. The listed
vote decides, including on refusal. The second restart checks token
zero, a second token, both accounts, the contract and the rest of the
transfer state. The test also checks that the vote round cleared.

The transfer snapshot and optional spot deployment records both model
token +0x12c. The [deployment handler](../RE-004-i3908-spot-token-records/)
checks this column at 0x2c542ac. In the Rust adapter a match in either
snapshot counts as a duplicate. Setting writes both when records exist.
Pending requests at +0x5f0 are separate. Unsetting clears the limit
and retains the address and decimals. Absent transfer state starts
with a zero limit and preserves a prior BB(L) stop on attachment.
Neither the duplicate snapshot representation nor the local restart
format is a claim about the node's storage format.

[offline.log](offline.log) retains the initial missing vote, the duplicate
miss in the first adapter and an assertion corrected for the action
index in the error. The final 35 tests pass. The deployment and two
RE-012 replays cover the other shared records and source pins. The
ledger does not persist separate holder indices, user record indices
or arithmetic reports. Those remain checks of the executor harness
and Exchange model. No code match, gate or full checkpoint claim.

~~~sh
p=research/work-items/RE-010-i3912-usdc-contract-ledger-115
python3 -B "$p/verify.py" | diff - "$p/contract.log"
python3 -B research/work-items/RE-004-i3908-spot-token-records/verify.py
python3 -B research/work-items/RE-012-i3927-node-disabler-votes/verify.py
python3 -B research/work-items/RE-012-i11360-scheduled-freeze/verify.py
RUST_TEST_THREADS=2 cargo +1.95.0 test --manifest-path src/hl-node/Cargo.toml --offline --locked -j4 --lib -- \
  usdc_votes global_votes_stop_withdrawals refused_evm_block_tests failed_transfer_vote global_votes \
  usdc_check::tests ledgers::tests l1_to_evm::tests cap_markets_vote hard_policy token_records records_as_0x2948700
(cd "$p" && sha256sum -c MANIFEST.sha256)
~~~
