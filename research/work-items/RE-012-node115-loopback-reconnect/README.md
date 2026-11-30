# RE-012 peer reconnect across checkpoint heights

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested from base `79a10fd1405d1a045b393314aa0419b123340b92`. Components
include the independently authored node runtime and transport. The bounded
question was whether a second connection to the same seed can finish with the
correct follower state.

## Observed wire structures

The node's request decoder at `0x5aac6a0..0x5aac7b7` distinguishes
`ClientBlocks` (tag 0), `Peers` (1) and `GossipStatus` (2).
The status structure includes the peer's latest height. [Request, status and error evidence](../RE-012-node115-gossip-rpc-connections-local-state/README.md)

The tag-zero ABCI greeting decoder at `0x5821aa0..0x5821f27` reads a byte
vector, a u64 and a greeting hash. The reconstructed loopback engine sends its
height in that u64. The EVM KVS decoder at `0x26ff830..0x270000c` reads key/value
byte-vector pairs or an end marker. Neither KVS message carries a height.
[Stream decoder evidence](../RE-012-node115-stream-protocols/README.md)

## Source-built node behavior

A caught-up follower requested peers and status and skipped ClientBlocks. Its
local seed waited on a third accept, while the follower waited for the server
thread to finish. After correcting just the request count, reconnecting a
height-two follower to a height-one seed transferred two stale key/value
pairs and changed the follower's root. The log records both failures.

The source-built loopback coordinator now uses the same height comparison on
both sides of the optional block request. It applies the KVS snapshot only
when the greeting height matches the follower's height after block replay.
A reconnect at equal height finishes. A newer follower keeps its key/value
map, height and state root. The existing behind-follower test still transfers
four blocks and converges to the seed root.

The regression opens real IPv4 loopback sockets and uses synthetic blocks
and temporary directories. It bounds the wait so the original deadlock
produces a test failure. Results cover this coordinator and the decoded wire
structures above. Native scheduling decisions, public peer compatibility
and live chain state remain open. [Commands, negative controls and offline output](offline-log.txt)
