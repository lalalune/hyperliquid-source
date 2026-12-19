# RE-004 #3929 - PerpMeta MessagePack decoders (assets)

Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
The captured binary is read as data, never executed.

## Result

| Start | End | Bytes | Function | Non-relocation bytes equal | Relocations |
|---|---|---:|---|---:|---:|
| 0x18039c0 | 0x1803ef8 | 1,336 | PerpMeta __Visitor::visit_seq over serde value::SeqDeserializer (bytes, rmp_serde::decode::Error) | 1,184 / 1,184 | 38 |
| 0x30e94a0 | 0x30ebefd | 10,845 | rmp_serde Deserializer::any_inner for the PerpMeta __Visitor | 10,221 / 10,221 | 156 |
| 0x4be2cc0 | 0x4be571d | 10,845 | same any_inner, second #115 image | 10,221 / 10,221 | 156 |

Compiled from source (harness/, Cargo, rustc 1.95.0, release, ThinLTO, 16 codegen units), unlinked, and
compared with the complete #115 .eh_frame FDEs: every byte outside the relocation fields is equal
(offline.log). Calls resolve to one #115 destination per compiled callee; GOT slots resolve to the named
import; jump tables match entry by entry; read-only operands are byte-equal. Data operands are read from #115
and checked, not placed by a link.

Owner: assets (owners.tsv: proved, rule own-type, PerpMeta).

## Registration

Only 0x4be2cc0 is registered by this packet (shard fp-assets.json, id node115-re004-perp-meta-rmp-4be2cc0).
It replaces main's reused-body entry node115-dcopy-4be2cc0 (RE-001-node115-exact-copy-registration), since
this body is compiled for that image. 0x18039c0 and 0x30e94a0 were already registered from source by
RE-001-node115-bytes-visit-seq-perpmeta (#3914); this packet reproduces them independently with a different
harness but does not register them again. Newly credited: 10,845 B (one window); already registered: 12,181 B.

## What changed against the TokenInfo harness

harness/ is a copy of research/work-items/RE-004-node115-token-info-rmp-decoders/harness with two type edits in
l/src/trackers.rs:

- MarginTableSerde.collateral_token is Option<Token>, not Token. The #115 visit_seq frees the
  margin_table_id_to_margin_table rows with element size 72 (shl 3; lea [r+r*8]); with Token the row is 64 bytes.
- Pdi wraps u64, not usize. With usize every byte is still equal, but the pdi read (any_num for a usize
  visitor) and the collateral_token read (u64 visitor) are two compiled callees that both resolve to the one
  #115 function 0x14b7aa0, so the relocation check fails (offline.log, --controls). One instance means one type.

Controls (offline.log): the TokenInfo harness and this harness with Token give 1,332 B and 10,880 B.

## Observations, inferences, limits

- Observed: the three bodies, their relocation destinations, negatives and controls in offline.log.
- Inferred: the two field types above. That Pdi is u64 rather than Token being usize is a choice: either gives
  the same code; the harness keeps Token(u64) because the other decoders of this harness use it.
- Not claimed: the PerpMeta visit_seq variants 0x2f88180 (1,485 B) and 0x47dad40 (1,735 B) and the any_inner
  variant 0x1c3a7f0 (10,745 B) are other inlining images and do not match this build (negatives).
- Tooling: rebuild.py limits a size-0 symbol in a mergeable constant section (.rodata.cst16, the LCPI field-name
  constants) to one sh_entsize entry when it records read-only operand bytes; fde_packet.py itself is unchanged.

## Replay

    python3 -B research/work-items/RE-004-node115-perp-meta-rmp-decoders/rebuild.py --check
    python3 -B research/work-items/RE-004-node115-perp-meta-rmp-decoders/rebuild.py --rebuild
    python3 -B research/work-items/RE-004-node115-perp-meta-rmp-decoders/rebuild.py --negatives
    python3 -B research/work-items/RE-004-node115-perp-meta-rmp-decoders/rebuild.py --controls
    python3 tools/run_tests.py --only tests/test_perp_meta_rmp_decoders_115.py

--rebuild and --controls need cargo +1.95.0 and the vendored crates under src/ (offline). No gate changes.
