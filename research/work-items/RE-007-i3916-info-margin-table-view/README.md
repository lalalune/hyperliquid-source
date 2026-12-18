# RE-007 node #115: margin table info view

Target: `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Component info-api, found by the risk lane (issue 3916). Partial packet: one function.
Crate: `src/node115-info-margin-table-view`, rustc 1.95.0, ThinLTO, 32 codegen units, dependencies from the repository vendored sources.

## Result

1 complete FDEs, 383 bytes: every byte outside relocation fields is equal (355 raw-equal bytes, 28 bytes in relocation fields).
The relocation fields are masked, not linked: the compiled object leaves them unresolved. This is a partial packet and changes no gate.

| Owner | Windows | Bytes | Raw-equal |
|---|---:|---:|---:|
| info-api | 1 | 383 | 355 |

**Checked for this window.** The FDE extent and every byte outside relocation fields. The relocation fields (the allocator, memcpy and handle_error imports, and the direct call to 0x2ee67a0) are masked, not linked.

**Observed.** The argument is a 24-byte struct passed by reference: a string slice (pointer, length) and a pointer to an L1Map. The body copies the slice into a new String with capacity equal to length, then builds an L1Map row iterator: when the first word of the map is not i64::MIN it is a VecDeque of 40-byte rows (capacity, buffer, head, length, split into its two slices), otherwise a BTreeMap (root, height, length). The iterator is passed by reference to 0x2ee67a0, a Vec from_iter that writes 16-byte elements: the row key converted from u64 to f64 and divided by 1e6, and the byte at row offset 0x20 (value offset 0x18). The result is (String, Vec) at offsets 0 and 0x18 of the return slot. Callers: 0x297c430, which resolves a margin table through 0x3c43150 before the call, and 0x2eec2d0 (two call sites). Both call through the GOT.

**Inferred.** This is the info-api view of a margin table: description plus tiers as (lower bound in USD, max leverage). The row value is modelled as MarginTier { upper_bound: Option<u64>, maintenance_deduction: u64, max_leverage: NonZeroU8 } following src/node115-risk-margin-table-serde; only its size and the leverage offset reach this code. Field and type names are ours.

**Build devices.** The tier conversion is a named From impl (a closure gave a different body in a trial not logged here). tier_nth, tier_for and tier_sum are extra users of the same iterator so the BTreeMap Iter::next stays out of line. codegen-units is 32 in Cargo.toml; the match depends on the unit count, and those trials are not logged in this packet.

**Not in this packet.** The callee 0x2ee67a0 (1354 bytes; the rebuilt from_iter is 1341 bytes and does not match) and the callers.

## Reproduce

    python3 research/work-items/RE-007-i3916-info-margin-table-view/verify.py            # committed bodies against the target
    python3 research/work-items/RE-007-i3916-info-margin-table-view/verify.py --rebuild  # compile again, require identical bodies
    python3 -m unittest tests.test_info_margin_table_view_115

## Windows

| Extent | Bytes | Owner | Function |
|---|---:|---|---|
| `0x2f138f0..0x2f13a6f` | 383 | info-api | Margin table info view: description cloned into a String, tiers collected as (lower bound / 1e6 as f64, max leverage) over L1Map<u64, MarginTier> rows of 40 bytes via the out-of-line from_iter 0x2ee67a0 |
