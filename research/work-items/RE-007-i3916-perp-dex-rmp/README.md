# RE-007 node 115: PerpDex MessagePack writers (0x4200e90, 0x2895f10, 0x535ef10)

Target: `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Found from the risk lane (issue 3916); the windows are registered under **exchange**, which owns the PerpDex type (its serde_json twin 0x42013b0 is registered exchange).
Crate: `src/node115-exchange-perp-dex-rmp` (bin `recon`), rustc 1.95.0, ThinLTO, 16 codegen units, dependencies from the repository vendored sources.

## Result

3 complete FDEs, 1338 bytes: every byte outside relocation fields is equal (1170 raw-equal bytes, 15 relocation fields per body; 15 data fields select the same bytes in the target). The relocation fields are masked, not linked: the compiled object leaves them unresolved. This is a partial packet and changes no gate.

| Extent | Bytes | Sink | FundingTracker writer called |
|---|---:|---|---|
| `0x4200e90..0x420104e` | 446 | `Serializer<&mut FallibleWriter>` | 0x44da080 |
| `0x2895f10..0x28960ce` | 446 | same layout (is_named flag at +0xb) | 0x276b430 |
| `0x535ef10..0x535f0ce` | 446 | same layout | 0x5b00700 |

All three are compared with the one compiled body. The two later extents are copies of the same source compiled in other contexts: their call targets differ (for example rmp `write_str` 0x25e8750 and 0x57cf860 instead of 0x41c6110), and each loads the keys from its own .rodata copy.

**Checked.** Each FDE extent, every byte outside relocation fields, and the data behind every data relocation: the field keys `books`, `funding_tracker`, `twap_tracker`, `perp_to_annotation` and the newtype name `Books`. `offline.log` lists each field.

**Not checked.** Function fields are recorded with the address the target selects there; their identity is not proved here. Three of them agree with windows other packets registered by name: 0x3d4f6d0 (rmp `write_map_len`), 0x3d50270 (`write_array_len`), 0x41c6110 (`write_str`).

**Source.** `src/main.rs`: `PerpDex { books: Books, funding_tracker: FundingTracker, twap_tracker: TwapTracker, perp_to_annotation: L1Map<Perp, Annotation> }` with derive(Serialize) and `skip_serializing_if = "L1Map::is_empty"` on the last field. The target loads the map length at +0x1f8 and writes a struct header of 3 or 4 fields from it. Field types and offsets follow the type tree in research/work-items/RE-001-node115-state-json-readers/harness/l/src (book.rs, trackers.rs, exch.rs). Book, TwapTracker and Annotation are stand-ins with the node 115 sizes. Their writers are out-of-line calls here, so their contents do not reach this body.

**Build devices.** `TwapTracker` sits in its own module `book`, as it does in the source tree. In the crate root its writer is inlined: the PerpDex body grows to 0x2ce (718) bytes (negative trial in offline.log). `main` keeps a second user of `FundingTracker::serialize`. With one user, that writer is inlined into PerpDex, which grows to 0x4d2 (1234) bytes (negative trial in offline.log). Node 115 calls it out of line at 0x4200f87.

**Inferred.** 0x44da080 is `FundingTracker::serialize` for the same sink: it is the only callee at that site, and it writes the keys asset_to_premiums ... perp_to_funding_clamp. This crate does not reproduce it exactly, and it is not registered here. The FundingTracker writers of the other two contexts, 0x276b430 and 0x5b00700, were already registered by other packets (research/byte-windows/fp-assets.json and the differing-callee copy shard); this packet takes no credit for them.

## Reproduce

    python3 research/work-items/RE-007-i3916-perp-dex-rmp/verify.py
    python3 research/work-items/RE-007-i3916-perp-dex-rmp/verify.py --rebuild
    python3 -m unittest tests.test_exchange_perp_dex_rmp_115
