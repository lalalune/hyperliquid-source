# RE-006 #3911 · Which functions the transport count covers

- Component: `transport`.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Read for function extents, never run.
- Claim: observation over committed inventories and the registry at fd0f068803. No count, owner or gate changes.

## Question

`total_function_windows` is 241, from
[the function inventory](../RE-012-node115-transport-function-inventory/README.md). The
[mapped inventory](../RE-012-node115-transport-mapped-inventory/README.md) has 192 functions. Which differ, and does 241
still match the registry?

## Result

[reconcile.py](reconcile.py) gives each function one row in [reconcile.tsv](reconcile.tsv). Every extent is a complete
FDE.

| Functions | Bytes | Reason |
| ---: | ---: | --- |
| 151 | 105,175 | in both |
| 94 | 44,741 | counted only: registered to transport |
| 39 | 30,892 | mapped only: registered to another component |
| 2 | 947 | mapped only: registered as library code |

**The denominator is 245 and it closes.** The function inventory, the first-party `transport` windows of the registry and
the rows of [the identity ledger](../RE-006-node115-transport-4of4-dec24-identity-ledger/) are the same 245 functions,
149,916 bytes, and `total_function_windows` in `research/progress.json` is 245. `scope.py` checks the first two against
each other for every function, the test the third and the fourth.

This is a statement about the count. Whether each owner is right is decided by the packets that assigned it.

## Earlier reading

The rest of this section is the original reading at fd0f068803, when the count was 241.

**241 no longer covers the registry.** With the seven late windows it would be 248, but the evidence for six of them
points to node-runtime:

| Window | Bytes | Evidence |
| --- | ---: | --- |
| `0x2b69d20` | 4479 | the function inventory reassigned it to node-runtime: `node/src/gossip_rpc_client.rs` Locations, callers `0x2ae0100 0x2cb1eb0` |
| `0x5a6a640` | 6506 | reassigned there too: `gossip_rpc_client.rs` Locations, only caller `0x5a82670` |
| `0x2a94660` | 18 | only caller is node-runtime `0x2ae0100`; the owner table has node-runtime |
| `0x2a9dcd0` | 313 | drop of the node port listener's accept future; first-party callers are node-runtime |
| `0x2aaece0` | 288 | drop glue of the gossip connect retry; first-party caller `0x2b69d20` |
| `0x2c8a330` | 711 | drop glue of the gossip exchange; every caller is node-runtime |
| `0x5b270c0` | 255 | drop of the `net_utils` `Stream::write_body` future: transport by its type |

The first two rows are a conflict between two committed sources. The inventory also says that `0x422eac0` and
`0x422ecc0`, which it counts, belong to foundation and evm.

Inference: if the owners follow this evidence, the count is 241 + 1 - 2 = 240. That needs owner changes in shards this
packet does not own, so it is a proposal for #3911 and nothing here applies it.

## Reproduce

    p=research/work-items/RE-006-node115-transport-4of4-dec24-scope-reconciliation
    python3 -B $p/reconcile.py          # seconds
    python3 -B $p/reconcile.py --live   # also compares the pinned owners with the live registry
