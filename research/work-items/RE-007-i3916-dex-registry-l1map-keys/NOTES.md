**Checked for each window.** The FDE extent and every byte outside relocation fields. The relocation fields (allocator and handle_error imports, the reserve helper and BTreeMap Iter::next calls) are masked, not linked.

**Observed.** Both bodies are the same code: a Vec<u64> from_iter over an L1Map row iterator whose rows are 184 bytes (a u64 key and a 176-byte value). The VecDeque branch steps its two slices inline; the BTreeMap branch calls Iter::next out of line. Each element is the row key. The growth path passes the element size 8 to the shared RawVecInner reserve helper as a runtime argument. Callers of 0x22b2450: 0x2a84e60 and 0x2a88c90; callers of 0x5ac9df0: 0x5582180, 0x5585290, 0x55890d0, 0x5589510. The RE-001 owner table puts 0x2a84e60 and 0x2a88c90 in dex-registry.

**Inferred.** The source is m.iter().map(|(k, _)| *k).collect() on an L1Map<u64, V> with a 176-byte V. V is not recovered; Value176 is a size stand-in.

**Build devices.** company() reserves three other Vec element types so the reserve helper keeps its element-size argument (without it the rebuilt body lacks one mov r8d, 8; trial not logged here). exercise() adds BTreeMap iterations. codegen-units is 4 in Cargo.toml; the match depends on the unit count, and those trials are not logged in this packet.

**Related, not matched.** 0x22b2120 and 0x5aca0f0 (813 bytes) and 0x22b2a70 and 0x5aca580 (1418 bytes) are collects of the same kind with other closures or row types.
