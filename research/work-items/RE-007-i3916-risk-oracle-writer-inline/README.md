# RE-007 node 115: Clearinghouse Oracle MessagePack writers with inlined map fields (0x2d18590, 0x2d18e80)

Target: `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Component risk (issue 3916).
Crate: `src/node115-risk-oracle-writer-inline` (bin `recon`), rustc 1.95.0, ThinLTO, 16 codegen units, dependencies from the repository vendored sources.

## Result

2 complete FDEs, 2778 bytes: every byte outside relocation fields is equal (2538 raw-equal bytes, 252 bytes in relocation fields; 17 data fields select the same bytes in the target). The relocation fields are masked, not linked: the compiled object leaves them unresolved. This is a partial packet and changes no gate.

| Extent | Bytes | Raw-equal | Sink |
|---|---:|---:|---|
| `0x2d18590..0x2d18b8f` | 1535 | 1417 | `Serializer<Vec<u8>>` (owned buffer) |
| `0x2d18e80..0x2d1935b` | 1243 | 1121 | `Serializer<&mut FallibleWriter>` |

**Checked.** Each FDE extent, every byte outside relocation fields, and the data behind every data relocation (field keys and the struct name). `offline.log` lists each field.

**Not checked.** Function fields are recorded with the address the target selects there; their identity is not proved here.

**Source.** The type tree and field order come from research/work-items/RE-001-node115-oracle-writers/replies.rs, which matches the other two copies of this writer (0x5180290, 0x5180a30). Two changes produce these copies: `L1Map::serialize` is `#[inline]` and writes `collect_seq(self.iter())` (pairs as an array, not a map). The target's callee 0x225cf20 writes an array header through rmp `write_array_len`, and the body builds the L1Map iterator enum in place (B-tree arm inline, `VecDeque::iter` call for the other arm, tag 2) before calling it.

**Observed.** In these copies the `msoe` struct (MidToSpotOracleEmaTracker: `e` map, `g` ErrDurGuard) and the `lmpe` map are written inline. The fields psro, pmpo, pmep and mpcg go through out-of-line `serialize_field` helpers.

**Inferred.** The two pairs of copies in node 115 are one source compiled in two contexts that inline the map serializer differently. Which crates those contexts are is not known.

**Negative trial.** `offline.log` ends with a scratch build of the unchanged RE-001 model: its bodies are 1200 and 894 bytes and do not fit these extents. The ratios logged there compare instruction text with displacements removed; unrelocated object operands (`[rip]`) count as differences, so even the matching build stays below 1. The byte comparison above is the evidence.

## Reproduce

    python3 research/work-items/RE-007-i3916-risk-oracle-writer-inline/verify.py
    python3 research/work-items/RE-007-i3916-risk-oracle-writer-inline/verify.py --rebuild
    python3 -m unittest tests.test_risk_oracle_writer_inline_115
