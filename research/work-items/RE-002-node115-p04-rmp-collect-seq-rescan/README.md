# RE-002 11389 · rescan of the p20 rmp-serde container census: 1 more collect_seq copy in node 115

Target: Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component Foundation, dependency `vendored-crates` (rmp-serde 1.3.0 `Serializer::collect_seq`; upstream code,
not first-party credit).

## Observation

`rescan.py` runs the census of `research/work-items/RE-002-node115-vendored-p20-rmp-containers` unchanged: same
probe crates, same `build.sh` (rustc 1.95.0, ThinLTO at 12, 6 and 3 codegen units), same selection rules
(dependency symbol, location proof, no rmp callee that the node labels as a different function). Only the packet
paths, the window prefix and the shard are redirected here, so every window outside this packet counts as taken.
Two clean builds select the same record (`offline.log`), from the 3-unit build:

| Start | Bytes | Raw-equal | Body | Element serializer called in 115 |
|---|---:|---:|---|---|
| 0x412dde0 | 799 | 754 | da4be83b | 0x41c3a60 |

An earlier run of this rescan (2026-12-22) also selected 0x4147310, 0x415e1e0, 0x416d870, 0x4170970, 0x417e6e0,
0x4182200 and 0x4184c30; main registered those first (`node115-harness-rematch-map-writers-*`), so the rerun on
today's registry leaves them out and they are not credited here.

Every byte outside the four-byte relocation fields
is equal. The function writes an array header with `rmp::encode::write_array_len` (0x3d50540 or 0x3d50270),
falls back to `MaybeUnknownLengthCompound` (0x41acd70 or 0x41acea0) and calls a `(T0, T1)::serialize` per
element. It has no direct `call` caller in 0x4000000..0x4300000.

## Inferences and unknowns

- As in the p20 packet, no call destination is claimed; the element types are stand-ins and only their layout is fixed.
- Why the p20 run did not select this extent (they may have been held by another packet at the time) is not
  established here.
- The node windows of the rmp callees say rmp 0.8.14 while the p20 packet names 0.8.15; this packet does not
  decide between them.

## Replay

```sh
p=research/work-items/RE-002-node115-p04-rmp-collect-seq-rescan
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/rescan.py"
python3 -m unittest tests/test_p04_rmp_rescan_115.py -v
bash research/work-items/RE-002-node115-vendored-p20-rmp-containers/build.sh work/a
bash research/work-items/RE-002-node115-vendored-p20-rmp-containers/build.sh work/b
python3 "$p/rescan.py" --write work/a work/b
```

No component gate changes.
