# RE-008 · Whole consensus events through the handler 0x2e098e0: blocks, votes, timeouts, certificates, timers

- Component ID: `consensus`
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit: none known; the Rust is independently written
- Claim status: behavior of the listed events, by emulation of the target bytes. No byte or source identity is claimed.
- Scope: `0x2e098e0` (30,816 B) called as a function, `(out, state, clock, event)`, on one persistent state per trace.
  Event word +0: 0x8000000000000000 + 0 (message), 2 (primary timer), 3 (leader timer) or 4 (vote timer). Message box word
  +0: block, or 0x8000000000000000 + 1 (timeout certificate), 3 (vote) or 4 (timeout).
- Excluded: the other event and message kinds (transactions, block requests and replies, message 5), blocks with
  transactions, more than 64 entries in a map, stake-set changes, panics and unwinding.

## Reproduce

```
P=research/work-items/RE-008-node115-consensus-event-trace
python3 $P/verify.py                          # about 45 s; needs work/hl-node-115.bin as tools/x86_115.py does
python3 $P/verify.py --show timeouts          # one trace, readable
(cd src/node115-consensus && cargo test --offline --locked --test event_trace)
python3 $P/model_controls.py TARGET_DIR       # edits the Rust in place and restores it
```

## Evidence

- `trace.tsv`: 949 events in 16 traces, 113 written by hand and 836 drawn from 12 fixed seeds against the target's
  current state. Four validators of stake 25; this node is signer 0 and leads every fourth round. Columns 4 to 9 are the
  reaction (dropped error tag, signers checked in order, block requests, QC conflicts, timers reset, outbound messages),
  the rest is the state after the event. A QC is `round/parent round/set round/block/signers`, a TC
  `round QC signer=high QC round,..`. The events lead to 172 commits, 140 votes and 9 proposals by this node.
- `functions.tsv`: the 184 target functions that ran (178,742 B of FDEs), with code hashes.
- `controls.tsv`: 17 patches of the target, each changes an event.
- `model-controls.tsv`: 16 edits of the Rust, each makes the replay fail.

Not target code: the allocator, `memcpy` family, digest `0x57e8d40` (block hashes are labels), signer check `0x57e8bd0`
and its parallel form for TC rows `0x564b510` (a signature names its signer; no key is used), signing `0x1588750`,
stake-set, proposer and jailed lookups, the block-request book `0x2e20050`, timers, channel, logs, metrics and the
interval gates `0x64e0008`, which always answer "not yet".

The same comparison on 20,772 events from 300 more seeds (100 to 399) also passed. That run is not retained.

## Observations

1. A block is tested against the store before its signature: below the committed round (tag 3), already stored (4), or a
   second block of a round without a QC for it (0x10). No signature is checked in these cases.
2. After every block event, refused or not, `0x2e0b612` runs the commit `0x2e157c0`, which ends with the vote
   (`0x2e16ba1`) and a proposal attempt (`0x2e16ba9`). A refused block can thus still release a vote that was waiting for
   the earliest vote time.
3. A timeout for another round is not simply dropped (`0x2e0b318` to `0x2e0c034`). If its high QC is newer than the
   retained one, the QC alone is verified (`0x595fd20`) and processed, which can advance the round. The sender's signature
   is not checked on this path. If the timeout's round is then current, it goes through the full handler `0x2e08b90`,
   which checks the same QC again (`0x2e0f144`, `0x2e0f170`).
4. A timeout certificate for the current or a later round is verified, then its high QC is processed (`0x2e0ebe7`), then
   the round advances with the certificate (`0x2e0ec1e`). A high QC at or above the current round advances twice.
5. A QC completed by votes, a TC and a timeout quorum each end with a proposal attempt when they advance the round. With
   no transactions it only finds missing ancestors (request reason 5); an empty block waits for the leader timer, which
   sets state +0x8d1.
6. The second expiry of the primary timer in a round sends the local timeout again.

## Rust

`src/node115-consensus/src/voting/event.rs`: `ConsensusMachine::handle_event`, the first single entry point for votes,
blocks, timeouts, certificates and timers on one state. The vote and commit functions now accept the full-certificate
`RoundState`, which they could not share with vote and timeout handling before. Observations 1 to 3 were not modeled.

## Next question

Blocks with transactions and the request and reply messages through the same entry, then `src/hl-node` driving
`ConsensusMachine` from its loopback transport.
