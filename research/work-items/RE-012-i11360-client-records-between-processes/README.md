# RE-012 #11360: `Client` records and live streams between separate processes, with the peer limits applied

- Component ID: `node`, gossip stream (port 4001) and gossip RPC (port 4002).
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
- Question: do `hl-node` processes built from this repository exchange #115 `ClientBlocks` records and live
  stream messages, check them against validator stakes in their own state, and answer each limit as #115 does?
- Claim status: `wire.tsv` was captured from the sockets of our own processes on 127.0.0.0/8. `read.tsv` comes
  from interpreting #115 code over those bytes. The limits and the state fields come from earlier packets,
  linked below, and were not derived again.
- Scope: checklist items 3 and 4 of #11360. No #115 process ran and no other host was contacted.

## What was missing

`hl-node --loopback-listen` answered 4002 with this engine's own block format, which no #115 node reads. The
`Client` record path was only reachable from library tests, with stakes that the test supplied. Port 4001 was
never opened, so its limits had no running listener.

A state with a stake history now uses the #115 records on 4002, and opens 4001. A state without one can check no
certificate and keeps the earlier local format.

## Stakes from the state

[nv_state.rs](../../../src/hl-node/src/nv_state.rs) fills the verifier (`0x2cbfd10`) from the node's own
staking state. The projection rules and offsets are those of the
[startup](../RE-012-node115-gossip-execution-startup/README.md),
[stake projection](../RE-012-node115-gossip-stake-projection/README.md) and
[publisher](../RE-012-node115-gossip-replay-state/README.md) packets. Two inputs are simpler than in #115, and
both are assumptions:

| Input | #115 | Here |
| --- | --- | --- |
| Proposer set of each stake row (row `+0x30`) | a copy of `S+0xdb8` from when the row was made | the current set for every row |
| Jailed signers by round (`S+0xed8`) | one copy for each change, made at `0x420b900` | one row at the hard fork round, with the current set |

So a block near a change of either set may be judged differently than by #115. The tests change neither.

## What the processes exchange

`src/hl-node/tests/client_records_processes.rs` starts real `hl-node` processes on their own loopback addresses.
The validators have deterministic test keys, used only offline.

1. A seed has three blocks, with one, no and two transactions. A second node reads them through a recording
   proxy, checks the certificates, replays the blocks and reaches the root of the seed. A third node only knows
   the second one and reaches the same root.
2. Two peers open live streams, one for each broadcast group. The second node dials both back before it accepts.
   It then lists them on 4002.
3. The seed returns with two more blocks. They reach all nodes, and both streams.
4. A live peer reads blocks 1 to 5. The records equal those of the seed.
5. The peers leave, and the list is empty again.

Further tests sync 210 blocks in requests of 100, 100 and 10, and change one byte of a transaction in transit.
The changed record is refused (`InvalidAttachment`), and the same record is then taken from an honest peer.

`verify.py` passes every captured frame through #115 code: frame reader, body reader, body writer and frame
writer. All 28 frames are identical after that round trip, also the four that are LZ4 compressed. The other 4
rows are closes without a reply. The harness is that of the
[live connection packet](../RE-012-i11360-live-connection-wire/README.md), which it pins by digest. Four functions
had to be added: `0x5aabd20`, `0x5aa9710` and `0x5aa9850` for a status, and `0x4e182e0` for a transaction hash.

## Limits on the running listener

| Port | Condition | Answer | Evidence |
| --- | --- | --- | --- |
| 4001 | state request while there is no quorum | `[2]`, before the dial back | [replies](../RE-012-node115-gossip-listener-replies/README.md) |
| 4001 | dial back fails | close | same |
| 4001 | another state request of the address in the same ten minutes | `[5]` | [limits](../RE-012-node115-connection-limits/README.md) |
| 4001 | third stream of an address | close | [policy](../RE-012-node115-gossip-listener-policy/README.md) |
| 4001 | ninth address | `[4]`; accepted once another has left | [limits](../RE-012-node115-connection-limits/README.md) |
| 4002 | 17th connection at once | close | `GossipLimits` in [gossip_rpc.rs](../../../src/node-runtime/src/gossip_rpc.rs) |
| 4002 | after 10,000 blocks in a minute | `RateLimited` (3) | same |
| 4002 | block request of an address without a stream | `PeerOnlyRequest` (0) | same |
| 4002 | 1,001st connection of an address in a minute | close | same |

The registry is locked for each decision only, not while a peer is dialed back. Otherwise one silent peer would
hold up all others.

## Differences from #115 that remain

- A stream gets a block after this node has applied and stored it. #115 relays a block before it applies it
  ([replay state](../RE-012-node115-gossip-replay-state/README.md)). The bytes are the same, the time is not.
- The first verified block sets the quorum flag. #115 sets it from the consensus state.
- No peer is offered a state. A state request gets `[2]`, as from a #115 node without one.
- `hl-node` asks for blocks each second. It does not open a stream to its peers itself, so transactions that come
  before their block are not exercised between processes.
- The greeting contents on 3999 are still local. A state root of this engine is not a #115 state root.

## Reproduce

```sh
p=research/work-items/RE-012-i11360-client-records-between-processes
python3 -B $p/verify.py --self-test
cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --test client_records_processes
(cd $p && sha256sum -c MANIFEST.sha256)
```

`--self-test` also patches three instructions of the #115 writers; each patch must change rows
([controls.json](controls.json)). With `HL_WIRE_OUT=<dir>` the test writes the captured rows instead of comparing
them; `wire.tsv` is `limits.tsv` followed by `sync.tsv`. [offline.log](offline.log) has the output of these commands.

## Next

A stream dialer in `hl-node` (`0x5a64aa0`), with the choice of peer and the reconnect timing of item 5. It would
also exercise transactions before their block. A live #115 peer needs authorization for public networking.
