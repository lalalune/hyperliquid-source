# RE-012: three gossip RPC exchange windows are node-runtime code

- Component: `transport` (issue #3911); the three windows move to `node-runtime` (issue #3927, node runtime and gossip)
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Static analysis of the ELF only; nothing is executed.
- Claim status: owner correction. Component field only, in place in `research/byte-windows/fp-transport.json`; ids, extents, labels, sources
  and relocation records are unchanged. No window is added and no byte credit is created.

| Window | Extent | Bytes |
| --- | --- | ---: |
| `node115-fp-transport-exchange-2b69d20` (timed exchange poll) | 0x2b69d20..0x2b6ae9f | 4,479 |
| `node115-fp-transport-exchange-5a6a640` (request poll, exchange inlined) | 0x5a6a640..0x5a6bfaa | 6,506 |
| `node115-fp-transport-exchange-2c8a330` (exchange future drop, retry drop inlined) | 0x2c8a330..0x2c8a5f7 | 711 |

## Observations ([verify.py](verify.py), output in [offline.log](offline.log))

- 0x2b69d20 is called only from 0x2ae0454 and 0x2cb2101, inside the gossip request polls 0x2ae0100 and 0x2cb1eb0,
  which the registry already places in node-runtime. Its body references the Location
  `node/src/gossip_rpc_client.rs:75:13` and the string "send gossip rpc request".
- 0x5a6a640 is called from 0x5a83698 and 0x5a85a2c (unregistered). Its body references the Locations
  `node/src/gossip_rpc_client.rs` 73:96 and 75:13 and the strings `gossip_rpc_request` and "send gossip rpc request".
- 0x2c8a330 has 13 direct call or jump sites; the 11 in registered windows are all node-runtime (gossip connect future
  drop 0x2c83740, nested timeout drops 0x2c94450, 0x2c944c0, 0x2cac380, the request poll 0x2cb1eb0 and others).
  It has no Location of its own.
- In all three, the `net_utils/src` Locations (async_sleep_retry.rs, tcp/read.rs, tcp/write.rs) come from inlined
  net_utils code.

## Inference

The three are the node's own gossip RPC client future (node/src/gossip_rpc_client.rs) and its drop glue, with
net_utils inlined. They belong with their node-runtime callers, like the exchange drop 0x5a41000
([RE-012-node115-exchange-drop-owner](../RE-012-node115-exchange-drop-owner/README.md)) and the request polls
0x2ae0100 and 0x2cb1eb0. The transport function inventory had already reviewed 0x2b69d20 and 0x5a6a640 as node-runtime
([reassigned.tsv](../RE-012-node115-transport-function-inventory/reassigned.tsv)); the registry placed them in transport
when the gossip-exchange-poll and gossip-request-inlined packets landed. The module path is inferred from the
Location strings; no symbol names it. The verdict for 0x2c8a330 rests on its callers only.

Not changed: the connect-retry drops 0x2aaece0 and 0x5a4aa40, the frame-read drop 0x5958200 and the `Stream::connect`
drop 0x2caaf60 drop net_utils futures and stay transport.

offline.log was recorded before the component change, so its window lines still say `component transport`.

    python3 research/work-items/RE-012-node115-gossip-exchange-owner/verify.py
