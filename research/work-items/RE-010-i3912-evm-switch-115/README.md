# RE-010 #3912 · Vote ee and the optional EVM user setting

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base f6405e3fee6, synchronized through ab772bc862c.
Offline instruction interpretation with synthetic inputs.

## When does action 65 touch a row?

The [reader and writer comparison](forms.py) passes selector zero and
110 [forms](forms.tsv) to 0x38d96c0. Both writers agree across 34
accepted cases. The other 76 return 0xc0. A missing map key and nil
both give byte 2 at +8 of the action with tag 0xc7. The named writer
emits usingBigBlocks with nil and the compact writer retains the slot.
An array missing that slot fails. Text, binary and ordinal zero keys
work, including unsigned U8 and U64 encodings. The U16, U32 and signed
integer controls fail, as do duplicate fields and unknown names.

[verify.py](verify.py) reuses the [vote probe](../RE-010-i3912-transfer-switch-115/)
to apply tag 73 to each of the four initial and proposed Boolean pairs.
The entire seeded exchange is compared after the store. Field 38 of
the runtime checkpoint writes evm_enabled with that value. Each
[wrapper](../RE-010-node115-dispatch-arm-emulation/) gets that byte
and the decoded option from one of seven accepted forms.

| Vote executor | Field offset | Action wrapper |
| --- | --- | --- |
| 0x28cd7a0 | 0x42ad | 0x2c1d590 |
| 0x538cd30 | 0x42ad | 0x5532980 |
| 0x5397b50 | 0x4e1d | 0x5523dd0 |

In the [84 calls](target.log), a disabled EVM produces 0x92 even for
byte 2. When enabled, 2 succeeds without calling the map helpers.
Bytes 0 and 1 reach both helpers and write the second test row at
+0x1c, leaving the previous row untouched. The wrapper probes use
the existing admission hooks and a two-key leaf. The field and
payload connect separate interpreters. No captured execution.

## Rust scope

SignedBody normalizes these inputs while NamedAction keeps its canonical
input contract. The [ledger tests](../../../src/hl-node/src/block_actions/tests/transfer_switch_vote.rs)
supply signer addresses and check both directions, voting before and after
quorum, restart, the separate contract request gate and an existing
withdrawal stop. A selected ee creates the ordinary transfer section
if absent, including for false. Without either state source the existing
ledger default still permits user choices. The state-file path reads field
38 and continues to exclude global votes. Its checkpoint test starts
without a row and checks nil, false, true and nil after successive reloads.
This work does not establish a whole executor match or close a component gate.

## Replay

~~~sh
p=research/work-items/RE-010-i3912-evm-switch-115
python3 -B "$p/forms.py"
python3 -B "$p/verify.py" | diff - "$p/target.log"
python3 -B research/work-items/RE-012-i11360-scheduled-freeze/verify.py
python3 -B research/work-items/RE-012-i3927-node-disabler-votes/verify.py
cargo +1.95.0 test --manifest-path src/action-wire/Cargo.toml --locked --offline -j2
RUST_TEST_THREADS=2 cargo +1.95.0 test --manifest-path src/hl-node/Cargo.toml --offline --locked -j4 --lib -- \
  transfer_switch_vote usdc_votes global_votes_stop_withdrawals refused_evm_block_tests failed_transfer_vote \
  global_votes usdc_check::tests ledgers::tests l1_to_evm::tests cap_markets_vote hard_policy token_records \
  records_as_0x2948700 big_blocks disable_trader state_orders state_start::clock_tests
~~~

[Action-wire log](wire.log) and [node log](offline.log) start at test
execution. The local node build used OpenSSL 3, CXXFLAGS=-include cstdint
and disabled test debug info.
