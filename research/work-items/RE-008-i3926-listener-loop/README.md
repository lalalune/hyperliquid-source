# RE-008 #3926 · Consensus listener loop after a queue send

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Consensus. Base 2489f9cfe8. Does closing the queue receiver make the
reader close its stream or release the peer count early?

## Evidence

The [connection teardown trace](../RE-012-consensus-connection-teardown-115/)
follows the poll and the cancellation path. The [queue comparison](../RE-008-listener-queue-channel-115/)
describes the separate send. Here one Rust future connects the repository
frame reader, prefix and kind selection, metered channel and peer counts.

The state table at 0x604364 points into the poll FDE at 0x2af8be0.
The no-message path at 0x2af932c goes straight to 0x2af93bb. The send at
0x2af93b6 returns to the same instruction. The next two instructions read
a flag and replace RAX with a pointer. Neither branches on the send result.
The worker then arms the next read with the same 11,000,000 byte limit.

At 0x2af96e7 the closing path takes the count lock. The sequence at
0x2af97bb saturates at zero. Unlock precedes the call to the stream
destructor at 0x2af97e0. The suspended future's drop body at 0x2aa96b0
has no compare-exchange. The replay checks both release order and the
count left after cancellation. These are observations of the existing
behavior, not a recommendation for a connection accounting policy.

## Reproduction

From the root on Linux x86-64 with Rust 1.95.0 and Capstone:

```sh
python3 -B research/work-items/RE-008-i3926-listener-loop/verify.py --rebuild
PYTHONPATH=tools:tests:. python3 -B -m unittest -v test_consensus_listener_loop_115
```

The reader receives in-memory bytes through AsyncRead with a suspension
before each read. No socket is opened. Only synthetic tests run. The
verifier reads the node as data, checks three function extents and rejects
35 single-byte changes at selected instruction sites.

* 630 cases combine seven kinds, three frame flags, three chunk sizes,
  two receiver states and five scripted outcomes. All begin with a delivery
  and a limited frame. A later rejection leaves the fourth frame unread.
  Delivery and limiting both continue even with a closed receiver.
  Open receivers preserve frame order and drain the auxiliary count to zero.
* Five additional cases check short identities, a missing or unsupported kind,
  malformed compressed input and an oversized header.
* At all 28 incomplete next-frame offsets, cancellation drops the in-memory
  stream and sender after the first delivery, with no count release.

## Comparison limits

The full Rust poll is 8,328 bytes. The node spans 4,137 bytes to 0x2af9c09
exclusive. No placement or aligned comparison. The Rust poll contains
parts of the reader and test instrumentation. Its relocation at +2054
loads the scripted read function into R14. The other recorded fields
reference prefix decode, metered send, release and stream drop. The node
calls its frame poll separately at 0x2af8c57.

The script supplies body and policy outcomes after prefix validation.
It does not reproduce the decoder, authorization, limiter or identity
internals. The queue holds the synthetic frame in the Bytes variant of a
boxed Outbound. The tests do not identify the native downstream consumer
or prove the payload variant. No acceptance changes.

MIT. The stream script adapts [tcp_connection.rs](../../../src/net-utils/tests/tcp_connection.rs).
The build reuses [connection::serve](../../../src/net-utils/src/tcp/connection.rs),
[listener prefix](../../../src/node115-listener-prefix/), and message layouts
from [batch 18](../RE-008-node115-consensus-identity-batch-18/).
