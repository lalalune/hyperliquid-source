# RE-006 #3911 · Which functions the transport count covers

- Component: `transport`.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Read for function extents, never run.
- Claim: observation over committed inventories and the registry at fd0f068803. No count, owner or gate changes.

## Rerun of 2026-12-25 (#3929)

After the owner moves of bc4b651261 the function inventory counts 238 functions (c8cc532789) and all of them are registered to
transport: no counted function rests on an inventory rule alone, and no transport window is missing from the count.

```
 152  105672 B  both
  86   43245 B  counted only: registered to the component
   1     450 B  mapped only: registered as library code
  39   30892 B  mapped only: registered to another component
```

The rerun before those moves, on `10aff042f7`, had 245 counted functions.

The sections below keep the original reading.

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
| 92 | 42,166 | counted only: registered to transport |
| 39 | 30,892 | mapped only: registered to another component |
| 2 | 947 | mapped only: registered as library code |
| 1 | 182 | registered to transport after the count, in neither inventory |

**Update after later reruns:** the function inventory now counts 243 (the earlier 241 had 3 functions that are not counted now and
`0x154f790` is the one transport window in neither inventory); the three mapped-only functions that were unregistered when
this packet was written are registered to foundation, and the seven late windows were counted or moved. The tables and
paragraphs below are the original reading at fd0f068803; `reconcile.tsv` and `offline.log` are regenerated against the
current inventories and registry.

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
