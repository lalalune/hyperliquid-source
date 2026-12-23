# RE-012: the gossip RPC exchange future drop 0x5a41000 is node-runtime code

- Component: `transport` (issue #3911); the window moves to `node-runtime`
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Static analysis of the ELF only; nothing is executed.
- Claim status: owner correction. Component field only, in place in `research/byte-windows/fp-transport.json`; the id,
  extent, label, source and relocation records of `node115-fp-transport-exchange-5a41000` are unchanged. No window is
  added and no byte credit is created.

## Evidence

Observations ([verify.py](verify.py), output in [offline.log](offline.log)):

- 0x5a41000 (455 B) has 22 direct call or jump sites. 18 lie in registered windows: 12 under node-runtime (the gossip
  exchange request drops 0x5a3da50 and 0x5a44390, the nested timeout drops 0x5a48720, 0x5a48950 and 0x5a5cdc0, the
  copy 0x5a44990 and 0x5a5bd80) and 6 under foundation (0x5a45c10, 0x5a4a380, 0x5a4a630). None is under transport.
- The other 4 sites are in unregistered functions: 0x5a3c390, the exchange poll 0x5a6a640 (two calls) and 0x5a82670
  (two calls). The inventory packet's [reassigned.tsv](../RE-012-node115-transport-function-inventory/reassigned.tsv)
  already records 0x5a6a640 as node-runtime: it references `gossip_rpc_request` and `send gossip rpc request`.
- The model that rebuilt this drop ([RE-012-i3911-exchange-future-drops](../RE-012-i3911-exchange-future-drops/README.md))
  defines the future as `exchange` in its `user` crate, module `gossip_rpc_client`, not in its `up` (net_utils) crate.

Inference: 0x5a41000 is `drop_in_place` of the node's own exchange future (node/src/gossip_rpc_client.rs), so it
belongs with its node-runtime callers, like the request drop 0x5a3da50 that is already registered there.

Not changed: the connect-retry drop 0x5a4aa40, the frame-read drop 0x5958200 and the `Stream::connect` drop 0x2caaf60
from the same packet drop `net_utils` futures and stay transport. The module path of the exchange is inferred from
strings in its poll; no symbol names it.

    python3 research/work-items/RE-012-node115-exchange-drop-owner/verify.py
