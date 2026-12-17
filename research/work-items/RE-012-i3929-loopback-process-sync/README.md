# RE-012: block sync between `hl-node` processes

- Component: `transport`, integrated in `src/hl-node`; issue #3929 (RR-08, RR-09).
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Base commit: the parent of the commit that adds this packet.
- Status: integration of existing reconstructions. This packet has no new target
  observation and requests no gate.

## Change

`--loopback-listen` and `--loopback-peers` connect separate offline nodes. Both
refuse any address outside 127.0.0.0/8.

| Part | Origin |
| --- | --- |
| Ports 4002 and 3999 | jump table `0x9394e8`, `src/node-runtime/src/node_port.rs` |
| Frames, request and reply codecs, range errors, reply budget | `src/net-utils`, `src/node-runtime/src/gossip_rpc.rs` |
| Blocks, state root, use of the greeting to state that root | local to this engine |

A follower replays fetched blocks on a second engine. It switches after the root
matches the one stated by the peer and the checkpoint is stored.

## Results

[offline.log](offline.log) has the tests, which run the compiled program as
separate processes: relay of 205 blocks through a middle node, loss and return
of the seed, a killed follower, seeds with another chain or history, and false
roots, gaps, short, malformed, oversized and silent replies.

[container.log](container.log) has two containers of the offline release image
in one network namespace that has only a loopback interface. The follower
reaches height 120 with the root of the seed and keeps it after SIGKILL.
[container.sh](container.sh) takes a data directory written by
[seed.rs](seed.rs), compiled against the `hl_node` library.

## Limits

- This is not interoperability with a #115 node, which sends `Client` records.
- A matching root shows that a peer is consistent. No validator signature is
  checked, so the first peer with a longer valid history is followed.
- The #115 per-second request and block limits are not applied here.
- Peers are asked in turn. A read may wait five seconds, so a peer that sends
  slowly delays the others.
- `EvmKvs` is not used between processes. Blocks carry those writes.

Next question: can the follower take recovered `Client` records, with their
quorum checks, in place of `NodeBlock`?
