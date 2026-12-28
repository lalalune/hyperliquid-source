# RE-010 #3912 · USDC votes in the block and transfer ledger

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 2e81dcda8d7, synced to 657edfa1e08. Non-UI, synthetic offline
inputs. No captured process execution.

## Which transfer state receives BB(i) and BB(b)?

[verify.py](verify.py) follows a reversed sequence of address and amount
pairs through 0x38d96c0, checking the ascending map at +8 of action 95.
The unit string b gives the word 2^63 + 5. The script carries the 40
active bytes or fewer plus the live reader allocations into each vote
executor. It checks status and the synthetic 0x6000-byte owner, following
the put header for the balances. It then copies three fields to the
[HyperEvm checkpoint harness](../RE-009-node115-abci-hyper-checkpoint/)
using the node's field 31 source operands and its runtime writer 0x5673ff0.

| Executor | put +0x2678 | ul +0x26d2 | ub +0x26b0 |
| --- | --- | --- | --- |
| 0x28cd7a0 | 0x3780 | 0x37da | 0x37b8 |
| 0x538cd30 | 0x3780 | 0x37da | 0x37b8 |
| 0x5397b50 | 0x42f0 | 0x434a | 0x4328 |

The [52 rows](checkpoint.log) give case index, ul, input SHA-256,
status in hex and emitted HyperEvm SHA-256. Each row agrees across
three executors and both runtime layouts. Cases 0 through 23 use
[held.tsv](../RE-010-i3912-exchange-receivers-115/held.tsv) including
the 64, 65 and 128 key transitions. The last two reset ub with empty
and populated put. The comparison independently encodes the adjacent
fields. Addresses in put are 42-character hex strings starting with
0x. My initial comparison using binary addresses failed on case 1.
The four limbs of ub are written as one 32-byte big-endian binary.
Neither choice changes ul. Directing the store at 0x28d455f to the
low half leaves the high half uncleared. Inverting the test at
0x28d581c changes acceptance. Both fail the state check.

## Block implementation

[Choice](../../../src/hl-node/src/global_votes.rs) orders receivers and
rejects repeated addresses before recording support. The existing vote
tracker selects proposals and clears competing votes. A selected BB(i)
uses the same [checked subtraction](../../../src/exchange/src/global_actions.rs)
as Exchange. The first amount at or above 922337203685477580 rejects
the proposal with 0x154 before any change. Success retains zero entries
including new keys. BB(b) clears all four words of highest_rest.
The [tests](../../../src/hl-node/src/block_actions/tests/usdc_votes.rs)
exercise the planner and restore the local ledger between votes.

Absent optional transfer state models empty balances. Only a successful
nonempty subtraction creates that state. This is a local representation
choice. The existing tracker supplies quorum rules. This comparison
starts after selection on the executor side. The checkpoint harness
retains its existing stubs for unrelated fields and uses genesis data
for them. The block reports tags, without the diagnostic detail word
or underflow count. See the [earlier comparisons](../RE-010-i3912-exchange-receivers-115/)
for these. No compiled window or full-scope gate changes.

## Reproduction

Use the [same scoped Rust and OpenSSL environment](../RE-010-i3912-ee-transfer-queue-115/#reproduce)
as the failed transfer replay. [Offline tests](offline.log) omit dependency warnings
and build progress. The freeze and disabler manifests pin the shared files.

~~~sh
p=research/work-items/RE-010-i3912-usdc-vote-checkpoint-115
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py" | diff - "$p/checkpoint.log"
python3 -B research/work-items/RE-012-i3927-node-disabler-votes/verify.py
python3 -B research/work-items/RE-012-i11360-scheduled-freeze/verify.py
CARGO_INCREMENTAL=0 CARGO_TARGET_DIR="$PWD/work/vote3912/target" cargo +1.95.0 test \
  --manifest-path src/exchange/Cargo.toml --locked --offline -j2 \
  --test global_usdc_contract_115 --test end_block --test global_actions
RUST_TEST_THREADS=2 cargo +1.95.0 test --manifest-path src/hl-node/Cargo.toml --offline --locked -j4 --lib -- \
  usdc_votes failed_transfer_vote global_votes usdc_check::tests ledgers::tests l1_to_evm::tests cap_markets_vote hard_policy
~~~

## How does a bridge vote affect USDC?

Follow-up on e47790fa776. [switch.py](switch.py) runs all 16 boolean
inputs from the [bridge study](../RE-011-i3917-bridge-switch-votes/).
In each of 48 runs the decoded BB(L) or BB(o) reaches the same
dispatcher as the balance votes. We check its status, reports and
writes, then the ul byte through the runtime writer. The [log](switch.log)
records kind, value, initial ul and oaw, raw wire bytes, resulting ul
and oaw, report count and SHA-256 of HyperEvm. Both layouts agree.
BB(L) sets ul. Clearing it also clears Bridge2.oaw. The vote BB(o)
changes oaw alone. The withdrawal exception never changes ul.

Previously a [failed comparison](../RE-011-i3918-usdc-check/) set
L1ToEvm.usdc_stopped while withdraw3 read Freeze.withdrawals_stopped.
A vote lifting the withdrawal stop left the transfer stop set.
[Three new tests](../../../src/hl-node/src/block_actions/tests/usdc_votes/stop.rs)
all fail on that implementation. After the fix the block uses the
transfer switch when present. Without a transfer snapshot the old
bridge section keeps the stop. On attachment or first use, a stop
stored in either section wins. This resolves conflicting old local
ledger values without changing the on-disk schema. Replacing an
attached snapshot with another installs the supplied value.

The [integration test](../../../src/hl-node/tests/class_transfer.rs)
makes the EVM one unit short, detaches the transfer snapshot, persists
the ledger and restores it, then checks that reattaching transfer state
keeps the stop. The [before and after tests](stop.log) include a
withdraw3 after a synthetic failure, its rejection with tag 0x28,
the bridge-only exception and the vote clearing both. The interpreter
checks the vote and writer. The cross-action sequences run in Rust.

~~~sh
python3 -B "$p/switch.py" | diff - "$p/switch.log"
python3 -B research/work-items/RE-011-i3917-bridge-switch-votes/verify.py
RUST_TEST_THREADS=2 cargo +1.95.0 test --manifest-path src/hl-node/Cargo.toml --offline --locked -j4 --lib -- \
  usdc_votes global_votes_stop_withdrawals refused_evm_block_tests failed_transfer_vote global_votes \
  usdc_check::tests ledgers::tests l1_to_evm::tests cap_markets_vote hard_policy
RUST_TEST_THREADS=2 cargo +1.95.0 test --manifest-path src/hl-node/Cargo.toml --offline --locked -j2 --test class_transfer evm
~~~
