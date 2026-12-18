# RE-007 node #115: Vec of L1Map keys

Target: `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Component dex-registry, found by the risk lane (issue 3916). Partial packet: one shape, two copies.
Crate: `src/node115-dex-registry-l1map-keys`, rustc 1.95.0, ThinLTO, 4 codegen units, dependencies from the repository vendored sources.

## Result

2 complete FDEs, 1514 bytes: every byte outside relocation fields is equal (1458 raw-equal bytes, 64 bytes in relocation fields).
The relocation fields are masked, not linked: the compiled object leaves them unresolved. This is a partial packet and changes no gate.

| Owner | Windows | Bytes | Raw-equal |
|---|---:|---:|---:|
| dex-registry | 2 | 1514 | 1458 |

**Checked for each window.** The FDE extent and every byte outside relocation fields. The relocation fields (allocator and handle_error imports, the reserve helper and BTreeMap Iter::next calls) are masked, not linked.

**Observed.** Both bodies are the same code: a Vec<u64> from_iter over an L1Map row iterator whose rows are 184 bytes (a u64 key and a 176-byte value). The VecDeque branch steps its two slices inline; the BTreeMap branch calls Iter::next out of line. Each element is the row key. The growth path passes the element size 8 to the shared RawVecInner reserve helper as a runtime argument. Callers of 0x22b2450: 0x2a84e60 and 0x2a88c90; callers of 0x5ac9df0: 0x5582180, 0x5585290, 0x55890d0, 0x5589510. The RE-001 owner table puts 0x2a84e60 and 0x2a88c90 in dex-registry.

**Inferred.** The source is m.iter().map(|(k, _)| *k).collect() on an L1Map<u64, V> with a 176-byte V. V is not recovered; Value176 is a size stand-in.

**Build devices.** company() reserves three other Vec element types so the reserve helper keeps its element-size argument (without it the rebuilt body lacks one mov r8d, 8; trial not logged here). exercise() adds BTreeMap iterations. codegen-units is 4 in Cargo.toml; the match depends on the unit count, and those trials are not logged in this packet.

**Related, not matched.** 0x22b2120 and 0x5aca0f0 (813 bytes) and 0x22b2a70 and 0x5aca580 (1418 bytes) are collects of the same kind with other closures or row types.

## Reproduce

    python3 research/work-items/RE-007-i3916-dex-registry-l1map-keys/verify.py            # committed bodies against the target
    python3 research/work-items/RE-007-i3916-dex-registry-l1map-keys/verify.py --rebuild  # compile again, require identical bodies
    python3 -m unittest tests.test_dex_registry_l1map_keys_115

## Windows

| Extent | Bytes | Owner | Function |
|---|---:|---|---|
| `0x22b2450..0x22b2745` | 757 | dex-registry | Vec<u64> collected from the keys of an L1Map<u64, 176-byte value> (rows 184 bytes): VecDeque slices inline, BTreeMap Iter::next out of line |
| `0x5ac9df0..0x5aca0e5` | 757 | dex-registry | Vec<u64> collected from the keys of an L1Map<u64, 176-byte value> (rows 184 bytes): VecDeque slices inline, BTreeMap Iter::next out of line (copy) |
