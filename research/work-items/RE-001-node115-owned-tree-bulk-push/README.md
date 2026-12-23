# RE-001 node 115: BTreeMap bulk construction for the Vault row, two copies

Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Foundation lane, dependency rust-alloc, issue #11390.

Status: **two windows matched, relocation-qualified (6,238 bytes, 5,838 raw-equal).** Each complete `.text` FDE equals
the post-ThinLTO bytes of a rustc 1.95.0 build of [probe/rows.rs](probe/rows.rs) outside 102 relocation fields. No identity,
type or callback gate is claimed.

## Observations (asserted by packet.py --check)

| FDE | Bytes | Key | Value | Value drop |
| --- | ---: | --- | --- | --- |
| `0x1d3ff90` | 3,119 | 20 bytes | 184 bytes | `0x1c5b680` |
| `0x4ccdb60` | 3,119 | 20 bytes | 184 bytes | `0x4c30c00` |

- The function is `NodeRef<Owned, K, V, LeafOrInternal>::bulk_push` over `DedupSortedIter`, reached from
  `BTreeMap::from_iter`: it drops equal neighbours, appends to the right edge, grows new levels and finally steals into
  underfull right nodes. The panic locations are alloc's `btree/node.rs` lines 240, 367, 698 and 1538.
- One compiled body equals both 3,119-byte copies.
- 100 fields are `equal`: the destination is the same function, literal, location or allocator entry as in the build. Two are
  `registered`: the `vec::IntoIter` drop calls at `0x2824fc0` and `0x59d4c30`, whose destination is an already registered
  window but whose probe body differs (194 bytes here). Those two destinations are not reproduced by this packet.
- Controls: 342 one-bit changes and two one-byte shifts of the target are rejected.

## Inferences

- The 184-byte value is the `Vault` row already named by the readers and by the drop at `0x1c5b680`: two strings, an `L1Map`
  of 72-byte rows and a three-way tag whose last case owns an address set. Field names come from there, not from this code.

## Related

The third large copy, `0x1d1e010`, belongs to [RE-001-foundation-twap-build](../RE-001-foundation-twap-build/).

## Negative results

- The vault row alone in its crate at 5 codegen units (`OUT/control/vault`) compiles to 2,687 bytes instead of 3,119; at 16
  units it gives 4,629. A second plain tree in the same crate (`--cfg company`) moves the unit borders so that
  `DedupSortedIter::next` and the row moves inline as in the node. The unit count is a fitted build parameter; it is not
  evidence for the node's own crate layout.

## Reproduce

Linux x86-64, rustc 1.95.0. Objects are compared statically; nothing is run.

```sh
p=research/work-items/RE-001-node115-owned-tree-bulk-push
t=research/work-items/RE-002-node115-deque-pair-vec-collect/tools/packet.py
bash $p/build.sh work/owned-tree-bulk-push
python3 -B $t $p --rebuild --objects work/owned-tree-bulk-push/objects
python3 -B $t $p --check | cmp - $p/offline.log
(cd $p && sha256sum -c MANIFEST.sha256)
```

`--write` with `--lib` pointing at the published alloc and core rlibs regenerates records.json and the registry shard.
