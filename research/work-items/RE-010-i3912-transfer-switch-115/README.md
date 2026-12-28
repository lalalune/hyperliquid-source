# RE-010 #3912 · Global vote ii and spot contract requests

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 63412d16d03, synchronized through 7b90a4c6ac7.
Offline interpretation with synthetic state. No captured execution.

## Which switch does ii set?

[verify.py](verify.py) follows the [body reader](../RE-010-i3912-usdc-vote-checkpoint-115/)
from selector zero to the three global executors. Vote ii has tag 77
and the Boolean at +8. The nearby vote ee has tag 73. Both reject integer
zero and one, nil, a truncated binary header and empty text with 0xc0.

| Executor | ii store | Offset | ee store | Offset |
| --- | --- | --- | --- | --- |
| 0x28cd7a0 | 0x28d0019 | 0x37d9 | 0x28ce436 | 0x42ad |
| 0x538cd30 | 0x538f5b6 | 0x37d9 | 0x538d9c4 | 0x42ad |
| 0x5397b50 | 0x539a3d6 | 0x4349 | 0x53987e4 | 0x4e1d |

The [target log](target.log) covers all four initial and proposed Boolean
pairs in each layout and for each vote. The entire modeled exchange span
is compared after the write. Each vote leaves the other's field alone.
For ii, field 7 of [HyperEvm](../RE-009-node115-abci-hyper-checkpoint/)
at +0x26d1 in Exchange field 31 resolves to the store. The named checkpoint
contains l1_transfers_enabled followed by the resulting Boolean.
The harness passes that bit into 48 [contract requests](../RE-004-i3908-spot-token-records/).
The chain 3 refusal is 0x91 only when the bit is clear. Chains 0–2
store the request in either state. The checkpoint and request probes
use separate seeded states connected by the single observed byte.

## Rust scope

The existing vote tracker selects ii before block_actions writes
TokenRecords.evm_requests_open. The [tests](../../../src/hl-node/src/block_actions/tests/transfer_switch_vote.rs)
cover both vote directions, the listed vote after 70 percent stake,
ledger reload while pending and after selection, the request action
on chains 2 and 3 and retention of its previous record on refusal.
The block input must supply the token records when the vote decides.
Absent records give the existing unknown-state error of the reconstruction.
No native refusal is inferred for absent input. The tests supply signers
directly and use no EVM calls. No gate or executor byte match is claimed.

## Replay

~~~sh
p=research/work-items/RE-010-i3912-transfer-switch-115
python3 -B "$p/verify.py" | diff - "$p/target.log"
python3 -B research/work-items/RE-004-i3908-spot-token-records/verify.py
python3 -B research/work-items/RE-012-i3927-node-disabler-votes/verify.py
python3 -B research/work-items/RE-012-i11360-scheduled-freeze/verify.py
RUST_TEST_THREADS=2 cargo +1.95.0 test --manifest-path src/hl-node/Cargo.toml --offline --locked -j4 --lib -- \
  transfer_switch_vote usdc_votes global_votes_stop_withdrawals refused_evm_block_tests failed_transfer_vote \
  global_votes usdc_check::tests ledgers::tests l1_to_evm::tests cap_markets_vote hard_policy token_records records_as_0x2948700
~~~

[Offline Rust log](offline.log) from the local Linux build with test
debug info disabled, OpenSSL 3 and CXXFLAGS=-include cstdint.
