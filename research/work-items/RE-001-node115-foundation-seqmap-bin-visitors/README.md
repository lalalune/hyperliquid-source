# RE-001: SeqMap sequence visitors of node #115 with the allocator-api2 free (#3906)

Target: `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Result

31 complete `.eh_frame` FDEs, 35,411 bytes, are equal to post-ThinLTO bodies of `SeqMap<K, V, S>` `Pairs::visit_seq`
outside relocation fields (31,810 bytes raw equal). Every window has exactly one compiled body that fits, and every body
holds the `duplicate key` literal. Component `foundation`, first-party code (no dependency tag).

| SeqAccess | windows | bytes |
|---|---|---|
| `serde::de::value::SeqDeserializer` over the bytes of an rmp_serde `bin` value (one `visit_u8` per element) | 19 | 21,134 |
| a pair sequence (rmp_serde `SeqAccess`) | 12 | 14,277 |

27 windows (31,007 B) are on the foundation-p05 part list; 4 (4,404 B: 0x46fa0c0, 0x46fb050, 0x4708e40, 0x4709dc0) are copies of
the same shape on another foundation list.

## What made them match

The visitor source is the one in `RE-008-alt-spot-evm-outcome/harness/l/src/exch.rs` (`SeqMap`, `Pairs`). Built in that
harness, the closest bodies differed from #115 in one place: when `next_element` fails, #115 frees the `indices` table behind a
`layout.size() != 0` test, which the harness build folds away. That test is `allocator_api2::Global::deallocate`, so #115 builds
hashbrown 0.15.2 with its `allocator-api2` feature; the RE-008 harness builds it with `default-features = false`. This packet only
adds a binary crate that depends on the same library by path and turns the feature on (the `allocator-api2` source is the copy in
`RE-001-node115-alt-indexmap-dupkey-visitors/harness`). Built with 16 codegen units; at 8 units the bodies inline differently.

The key and value types come from the RE-008 type library. The label names only the visitor; the exact key and value types of each
window are not established beyond the layout facts the bodies show (pair size from the `cautious` cap, 32-byte buckets, callees).

## Method

`verify.py` takes every `Pairs::visit_seq` function section of the build and compares it with each #115 FDE of the same length that
no other shard holds, using `compare` from `tools/byte_progress.py` (PC32, PLT32 and GOTPCREL(X) fields masked; GOTTPOFF fields
accepted only as the named `gottpoff-ie-le` rewrite). It keeps the FDEs that contain `cate key` and match. The window checks, the
rebuild check and six negative controls are those of `RE-001-node115-alt-indexmap-dupkey-visitors/verify.py`.

## Reproduce

```
bash research/work-items/RE-001-node115-foundation-seqmap-bin-visitors/build.sh OUT
python3 research/work-items/RE-001-node115-foundation-seqmap-bin-visitors/verify.py --rebuild OUT/objects --self-test
python3 -m unittest tests.test_foundation_seqmap_bin_visitors_115
```

Two independent builds gave the same 31 windows (`offline.log`). Nothing is executed; the link step is `-Clinker=true`.
