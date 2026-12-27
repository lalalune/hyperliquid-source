# RE-012 #11360: a node process follows one peer on a live stream, and passes it on

- Component ID: `node`, gossip stream (port 4001).
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
- Question: does an `hl-node` process choose a peer, open a stream, dial again after a failure and relay what it
  receives as #115 does, also to a peer that takes blocks without their transactions?
- Claim status: `wire.tsv` was captured from the sockets of our own process on 127.0.0.0/8. `read.tsv` comes from
  interpreting #115 code over those bytes, and `row.tsv` from the pinned file. Timing, peer choice and relay rules
  come from the earlier packets linked below, and were not derived again.
- Scope: checklist item 5 of #11360, and the transactions before their block that item 3 left open. No #115 process
  ran and no other host was contacted.

## What was missing

The worker `NvStream::forward_client_blocks` existed, but no process ran it with real sockets. `hl-node` asked every
peer for blocks each second instead. Its listener relayed a block only after storing it, never relayed a transaction,
and remembered no transactions, so a `SplitClientBlocks` peer always got whole blocks.

## New finding: 1,000 known transactions per stream

Both copies of the listener write `0x3e8` to `+0x40` of the row that they add to the relay table with `0x2dc17f0`:
at `0x2ad22e1` in `0x2ad0db0..0x2ad4db7`, and at `0x2ace2c0` in `0x2accee0..0x2ad0db0`. The
[relay packet](../RE-012-node115-gossip-connection-updates/README.md) shows that `0x57e6750` drops the oldest digest
while there are more than this field allows, but not which value it has. Our listener used 0. A split peer of it could
therefore never be sent a block without its transactions. In `0x2ad0db0` the row is added before the greeting reply
is sent (`0x2ad2cb4`), so a peer misses nothing in between. [row.tsv](row.tsv) has the instructions.

## What the process does now

A node with `--loopback-listen` and `--loopback-peers` and a stake history follows one peer at a time
([live_stream.rs](../../../src/hl-node/src/live_stream.rs)):

| Step | Rule | Evidence |
| --- | --- | --- |
| Choice | shuffle the roots, take one; the list is only refilled when empty | [candidates](../RE-012-node115-gossip-outbound-candidates/README.md) |
| Attempt | five seconds in all, a new dial every two; a decoded refusal is final | same |
| After a failure | ask the peer for its peers, keep the validators, wait five seconds | same, [worker](../RE-012-node115-gossip-nv-worker/README.md) |
| Each message | 20 seconds and 10,000,000 bytes | [reader](../RE-012-node115-gossip-nv-reader/README.md) |
| After a lost stream | wait 100 ms, read the settings again, choose again | [reconnect](../RE-012-node115-gossip-nv-reconnect/README.md) |
| Missing blocks | from 4002 of the same peer, before the block that needs them | [bootstrap](../RE-012-node115-gossip-nv-bootstrap/README.md) |
| Relay | a verified block goes out before it is applied (`0x5a6e1e0`) | [replay worker](../RE-012-node115-gossip-replay-worker/README.md) |

## Which timer covers discovery

The [worker](../RE-012-node115-gossip-nv-worker/) sets request word 1 at
`0x5a859fd` and clears the poll state at `0x5a85a0f`. Its call at `0x5a85a2c`
enters `0x5a6a640`, the [same RPC poll as bootstrap](../RE-012-node115-gossip-nv-bootstrap/).
The first entry of the table at `0x939680` leads to `0x5a6a684`. Before the dial,
`0x5a6a6e5` loads 10.0 from `0x4593e8` for the duration conversion at `0x5a6a7f4`.
The failed-attempt wait at `0x5a86a00` has its own constant, 5.0 at `0x4593d0`.

The loopback adapter uses one deadline across dial, write and each partial read.
It still makes a single dial for discovery. This test covers the exchange on a
connected socket. It does not establish retry, scheduling or wakeup equivalence.
[Local test output](discovery.log) includes a complete reply and a slow reply.

## Tests between sockets

`src/hl-node/tests/live_stream_processes.rs`, against real `hl-node` processes:

1. The process opens a split stream. Three peers follow it: one takes whole blocks, one takes split blocks from the
   start, and one takes split blocks but joins after the transactions. Transactions arrive first and are passed on in
   order. The second peer then gets the two blocks without attachments. The other two get them whole. A gap is filled
   with exactly one request, for rounds 5 to 6. A changed transaction ends the stream. The next one opens 100 ms to
   2 s later, with the setting that was changed meanwhile. The block then comes from the honest answer.
2. A peer that closes is dialed at 0, 2 and 4 seconds and asked for its peers at 5. The listed validator is dialed at
   10 and refuses. The first peer is dialed at 15, accepts and stays silent. Its stream ends after 20 seconds, and it
   is dialed again 100 ms later. The peer that is not listed as a validator is never dialed. Each time may be up to a
   second late.
3. A node that does not listen opens no stream, because a #115 peer dials the address back.
4. Two processes follow each other, and the one that is behind catches up.

`verify.py` passes every captured frame through the #115 frame reader, body reader, body writer and frame writer. All
11 are identical after that round trip, also the three that are LZ4 compressed. It reuses the harness of the
[previous packet](../RE-012-i11360-client-records-between-processes/README.md), pinned by digest.

Controls: with `KNOWN_TRANSACTIONS = 0` test 1 fails, because the split peer gets a whole block. Two byte patches of
the #115 writers change rows ([controls.json](controls.json)).

Test 1 was unstable until round 6: it failed in 7 of 80 runs, 8 at a time. There were two causes.

- The test could write the override file twice in one second. #115 compares that time in
  [whole seconds](../RE-012-node115-gossip-mtime-precision/README.md), so no reload was due and the next greeting
  kept the old setting. The test now gives the second file a later time. With the same second forced, 8 of 8 runs fail.
- `hl-node` printed `synced to height=...` before it relayed the blocks that it had synced. A peer that subscribed in
  between was sent old blocks. Now it relays first. #115 also relays a block before it applies it. With 300 ms
  between the two steps, 8 of 8 runs fail in the old order and 0 of 8 in the new one.

## Differences from #115 that remain

- A transaction is relayed once. This is a local rule. Without it two nodes that follow each other would send one
  around for ever. What stops that in #115 is not known here.
- Blocks are relayed when they arrive, but applied in batches that end with a commit proof. #115 applies each block
  before it reads the next.
- Closed later: a block more than 30,000 rounds ahead or with another hard fork now ends a non-validator, as in
  the [exit packet](../RE-012-i11360-live-stream-exit/README.md).
- While a stream is open, the other peers are not asked for blocks. The peer of a new stream is asked once, for what
  it had before the stream opened.
- Only loopback addresses are dialed, also when an override file or a peer names another one.
- `[2]`, `[4]` and `[5]` replies end the attempt alike. The test only sends `[4]`.

## Reproduce

```sh
p=research/work-items/RE-012-i11360-live-stream-dialer
python3 -B $p/verify.py --self-test
cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --test live_stream_processes
(cd $p && sha256sum -c MANIFEST.sha256)
```

With `HL_WIRE_OUT=<dir>` the test writes the captured rows to `live.tsv` instead of comparing them. That file is
`wire.tsv`. [offline.log](offline.log) has the output of these commands.

## Next

The outgoing HTTPS client (item 6). A live #115 peer needs authorization for public networking.
