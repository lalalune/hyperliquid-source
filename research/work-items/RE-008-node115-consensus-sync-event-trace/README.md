# RE-008 · Transactions, block requests and block replies through the event handler 0x2e098e0

- Component ID: `consensus`
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit: none known; the Rust is independently written
- Claim status: behavior of the listed events, by emulation of the target bytes. No byte or source identity is claimed.
- Scope: `0x2e098e0` as in RE-008-node115-consensus-event-trace, now also with blocks that carry transactions and four
  more events: a transaction from a peer (box word 0x8000000000000000, `0x2e0a48e`) or from this node (event word +8 =
  0x8000000000000001, `0x2e0a6f8`), a block reply (`0x2e0a4a7`) and a failed request (`0x2e0a681`). The request book
  `0x2e20050` and the interval gates `0x64e0008`, stand-ins there, run as target code here.
- Excluded: requests from peers, message 5, the execution-state event (validator-set changes), panics and unwinding.

## Reproduce

```
P=research/work-items/RE-008-node115-consensus-sync-event-trace
python3 $P/verify.py                          # about 35 s; needs work/hl-node-115.bin as tools/x86_115.py does
python3 $P/verify.py --show sync              # one trace: each reaction and what it changed
(cd src/node115-consensus && cargo test --offline --locked --test event_trace)
python3 $P/model_controls.py TARGET_DIR       # edits the Rust in place and restores it
```

## Evidence

- `trace.tsv`: 1,009 events in 17 traces, 143 written by hand and 866 drawn from 12 fixed seeds. The columns are those of
  the event trace, with `alerts` for `requests`, plus the bodies sent to storage, both batch maps, the committed
  transactions and nonces, and the request book (`block/after round/reasons/requested/completed/state`). 194 events are
  replies.
- `functions.tsv`: the 284 target functions that ran (267,653 B of FDEs), with code hashes.
- `controls.tsv`: 12 patches of the target, each changes an event.
- `model-controls.tsv`: 19 edits of the Rust, each makes the replay fail.

Not target code: the stand-ins of the event trace, the transaction decoder `0x36abb10` and the event-log writers. Block
hashes and the hash of the one transaction above 5,000,000 bytes are labels; the other transaction hashes are the
target's Keccak-256. Signatures name their signer; no key is used. For a row with four or more transactions `0x2380120`
takes its scalar loop (`0x23801a8`), because the interpreter lacks instructions of the vector loop at `0x23801b0`.

The same comparison on 21,826 events from 300 more seeds (100 to 399) also passed. That run is not retained.

## Observations

1. A reply is first filtered as a whole (`0x2705af0`). A stored block keeps only its transactions, a block below the
   committed round is dropped with them, any other block needs a valid signature, certificate and proposer.
2. A supplied block has its certificate recorded (`0x2e0c83d`) and is stored (`0x2e0c86b`), but raises neither the
   highest QC nor the round. Errors of the storage step are dropped.
3. The handler uses the block and transaction hashes in the reply's rows and does not compute them: block d6 in a row
   that says e7 is stored as e7 (trace `faults`), transaction p9 as p8 (trace `sync`). Whether the decoder of the network
   message fills in or checks these fields is not established.
4. Transactions of a stored block above the committed round go to the second batch map (`0x2db2090`) when neither map
   nor the committed set has them. Only the size and the decoding are checked, not the broadcaster or the nonce; the
   vote checks those later and refuses the block (error 0x26).
5. A reply without a usable block counts as a failed request: the row stays, and the block is asked for again after one
   second. Any other reply removes the row, even if it lacks the wanted block.
6. "Received partial BlocksAndTxs response" is printed when every kept block's certificate is for a round above the
   requested one, or no block is kept; "Received large ..." is logged from 200 kept rows on. Neither changes the outcome.
7. Every message, accepted or not, ends with the sweep of the request book (every 60 s, rows older than 30 s); timers do
   not. After an accepted or refused transaction and after every reply the commit, the vote and a proposal attempt run,
   so a transaction can release a waiting vote or proposal.

Corrections to the existing model, which earlier traces did not reach:

- A commit whose chain does not contain the last committed block does nothing (`0x2e1903d`: the round at which the walk
  ends must equal the committed round; genesis counts as the round at state +0x388). The Rust committed such a branch.
  With this node as leader the target then asks its peers for the zero hash (trace `fork`).
- A committed transaction is removed from both batch maps (`0x2e174bc`), not from the second only after a first-map miss.
- The request for a transaction missing from a commit names the block that lacks it, which can be an ancestor.

## Rust

`ConsensusMachine::handle_event` (`src/node115-consensus/src/voting/event.rs`) takes the new events, holds the request
book and queues `OutboundMessageKind::BlockRequest`; proposal candidates now come from its own first batch map.

## Next question

The execution-state event `0x2e09c52` (jail and stake snapshots, broadcaster sets), then `src/hl-node` driving
`ConsensusMachine` from its loopback transport.
