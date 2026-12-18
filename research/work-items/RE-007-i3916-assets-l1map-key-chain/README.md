# RE-007 node #115: chained L1Map key collect

Target: `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Component assets, found by the risk lane (issue 3916). Partial packet: one shape, two copies.
Crate: `src/node115-assets-l1map-key-chain`, rustc 1.95.0, ThinLTO, 4 codegen units, dependencies from the repository vendored sources.

## Result

2 complete FDEs, 2836 bytes: every byte outside relocation fields is equal (2759 raw-equal bytes, 88 bytes in relocation fields).
The relocation fields are masked, not linked: the compiled object leaves them unresolved. This is a partial packet and changes no gate.

| Owner | Windows | Bytes | Raw-equal |
|---|---:|---:|---:|
| assets | 2 | 2836 | 2759 |

**Checked for each window.** The FDE extent and every byte outside relocation fields. The relocation fields (allocator, memcpy and handle_error imports, the reserve helper and BTreeMap Iter::next calls) are masked, not linked.

**Observed.** Both bodies are the same code: a Vec from_iter over a Chain of two L1Map row iterators (0x48 bytes each, copied with one 0x90-byte memcpy; tag 3 marks an exhausted half, tag 2 the VecDeque form). Rows are 48 bytes. Each element is 8 bytes: the address of the row key (the row start for the VecDeque form, the key reference returned by Iter::next for the BTreeMap form). Callers: 0x2c47660 for 0x22b2a70; 0x55aca20 and 0x55b2720 for 0x5aca580. The RE-001 owner table puts both functions and 0x2c47660 in assets.

**Inferred.** The source is a.iter().map(|(k, _)| k).chain(b.iter().map(|(k, _)| k)).collect::<Vec<&K>>() with an 8-byte K and a 40-byte value. Chaining first and mapping once (ck_a in the crate) gives a 1449-byte body that does not match. K is modelled as u64 and the value as V40; neither is recovered.

**Build devices.** All other functions in keys.rs are company that keeps the BTreeMap Iter::next and the reserve helper out of line. Removing the kw_* and kv_* groups loses the match. codegen-units is 4 in Cargo.toml (5 also matches); other counts do not, and those trials are not logged in this packet.

## Reproduce

    python3 research/work-items/RE-007-i3916-assets-l1map-key-chain/verify.py            # committed bodies against the target
    python3 research/work-items/RE-007-i3916-assets-l1map-key-chain/verify.py --rebuild  # compile again, require identical bodies
    python3 -m unittest tests.test_assets_l1map_key_chain_115

## Windows

| Extent | Bytes | Owner | Function |
|---|---:|---|---|
| `0x22b2a70..0x22b2ffa` | 1418 | assets | Vec<&u64> collected from the keys of two L1Map<u64, 40-byte value> row iterators, each mapped to its key and then chained; BTreeMap Iter::next out of line |
| `0x5aca580..0x5acab0a` | 1418 | assets | Vec<&u64> collected from the keys of two L1Map<u64, 40-byte value> row iterators, each mapped to its key and then chained; BTreeMap Iter::next out of line (copy) |
