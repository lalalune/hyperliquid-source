# RE-007 node #115: Vec<Option<u64>> of L1Map keys

Target: `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Component dex-registry (owner from the callers), found by the consensus part lane (issue 3926; the functions were on consensus-p01's address-proximity list). Partial packet: one shape, two copies.
Crate: `src/node115-dex-registry-l1map-option-keys`, a copy of `src/node115-dex-registry-l1map-keys` (RE-007-i3916-dex-registry-l1map-keys) with one change: the closure is `|(k, _)| Some(*k)` and the result `Vec<Option<u64>>`. rustc 1.95.0, ThinLTO, 4 codegen units, dependencies from the repository vendored sources.

## Result (offline.log)

2 complete FDEs, 1578 bytes: every byte outside relocation fields is equal (1522 raw-equal bytes, 64 bytes in relocation fields, 0 non-relocation differences).
The relocation fields are masked, not linked: the compiled object leaves them unresolved. This is a partial packet and changes no gate.

| Owner | Windows | Bytes | Raw-equal |
|---|---:|---:|---:|
| dex-registry | 2 | 1578 | 1522 |

**Observed.** Both bodies are the same code: a 16-byte-element Vec from_iter over the L1Map row iterator (rows 184 bytes, multiplier 0xd37a6f4de9bd37a7 = inverse of 23). Each pushed element is the constant 1 followed by the row's first word (the key). The VecDeque branch steps its two slices inline; the BTreeMap branch calls Iter::next out of line: 0x238aaf0 for 0x22b2750 and 0x51380a0 for 0x5acab10, the same callees as the Vec<u64> sibling windows 0x22b2450 and 0x5ac9df0. The reserve helper is 0x231e050 / 0x5963a10, also as in the sibling.

**Inferred.** The source is `m.iter().map(|(k, _)| Some(*k)).collect()` on an L1Map<u64, V> with a 176-byte V. Option<u64> is inferred from the element shape (tag word 1, then the key); any 16-byte, 8-aligned element with the constant 1 in its first word compiles alike, so the element type is not proved. V is a size stand-in.

**Callers.** 0x2c38992 (in 0x2c37ee0) for 0x22b2750; 0x558a3c7 (in 0x5589950) and 0x558b0a0 (in 0x558a600) for 0x5acab10. All three are listed in the part files as l1/dex_registry pdi lookup / name length <= 100 guard / submit functions.

**Negative result.** The unchanged sibling closure (`*k`, Vec<u64>) compiles to 757 bytes, not 789 (RE-007-i3916-dex-registry-l1map-keys).

## Reproduce

    python3 research/work-items/RE-007-i3926-dex-registry-l1map-option-keys/verify.py            # committed bodies against the target
    python3 research/work-items/RE-007-i3926-dex-registry-l1map-option-keys/verify.py --rebuild  # compile again, require identical bodies
    python3 -m unittest tests.test_dex_registry_l1map_option_keys_115

## Windows

| Extent | Bytes | Owner | Function |
|---|---:|---|---|
| `0x22b2750..0x22b2a65` | 789 | dex-registry | Vec<Option<u64>> collected as Some(key) from the keys of an L1Map<u64, 176-byte value> |
| `0x5acab10..0x5acae25` | 789 | dex-registry | same, copy |
