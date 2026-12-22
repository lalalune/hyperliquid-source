# RE-007 node #115: user margin with one position margin swapped, 0x4483920

Target: `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Component risk (issue 3916). Partial packet: one function. It changes no gate.
Crate: `src/node115-risk-side-margin-swap`, rustc 1.95.0, one codegen unit, indexmap 2.10.0 / hashbrown 0.15.4 / equivalent 1.0.2 from the vendored copies in src/node115-risk-spot-hold-release/vendor.

## Result

1 complete FDE, 650 bytes (0x4483920..0x4483baa): 602/602 bytes outside the 12 relocation fields (48 bytes) are equal, 0 differences, 3/3 negative controls rejected, and two rebuilds give the same object (offline.log).
The relocation fields are masked, not linked: the compiled object leaves them unresolved. offline.log lists each field and the destination #115 uses there; none of those callee bodies is part of this packet.

**Observed in #115.** Arguments: user map (IndexMap keyed by 20 bytes), pointer to a 20-byte user key, a u64 asset and a one-byte side. The body calls the predicate behind GOT slot 0x64e5ae8 (0x421a520) on the user key and returns 0 when it is true; looks the user up with IndexMap::get 0x47171f0 (0 when absent); hashes the asset with 0x47172c0 and finds it with IndexMapCore::get_index_of 0x3ed2d10 in the position map of the user (0x48-byte buckets); returns the aggregate at value +0x48 when the asset has no position; otherwise returns aggregate + bound[side] / leverage - margin(position). The add and subtract report overflow through GOT slot 0x64e4ea8 (0x4524e40) with locations l1/src/qtys/impl_ntl.rs:26 and impl_sz.rs:9, and the bucket index is bounds-checked (indexmap map.rs:762).

**Inferred.** Names (Pos, Agg, Side, swapped_margin, margin) and field meanings are inferred; the data model is the one of the sibling 0x44831a0 in src/node115-risk-leverage-update. The niche field type (NonZeroU64 px) is chosen because it reproduces the bucket layout. No call site of 0x4483920 is established in this packet.

**Build devices.** Extra `IndexMap::get` callers (other_get2..5) keep get out of line as in #115; sib_entry and sib_raw keep hash and get_index_of out of line; `.as_ref()` before `map_or` makes the closure take `&&Pos`, which reloads the leverage after the overflow report as #115 does. These are search results, not claims about the original source.

## Reproduce

```
python3 research/work-items/RE-007-i3916-risk-side-margin-swap/verify.py
python3 research/work-items/RE-007-i3916-risk-side-margin-swap/verify.py --rebuild
python3 tools/run_tests.py --only tests/test_risk_side_margin_swap_115.py
```
