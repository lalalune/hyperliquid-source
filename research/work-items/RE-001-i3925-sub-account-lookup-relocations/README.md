# RE-001 · Node #115 `SubAccountTracker` lookup relocations

Issue #3925 (`vaults`). Target: Linux x86-64 `hl-node` #115, `105,896,032` bytes,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Bounded question and result

The two `l1/src/sub_account.rs` lookup FDEs matched by
[RE-007 business-logic matches](../RE-007-node115-risk-exchange-vaults-logic-byte-matches/README.md)
kept 6 masked relocation fields after
[RE-001-i3925-vaults-relocations](../RE-001-i3925-vaults-relocations/README.md). Its rule F
drew IndexMap witnesses only from windows that still carried relocation lists, so it never
fired (`non_vault_indexmap_helpers: {}`). Can all 6 fields be bound from held-out evidence?

| Window | Bytes | Slots | Raw-equal before | Raw-equal after |
| --- | ---: | ---: | ---: | ---: |
| `SubAccountTracker::master_lookup` `0x366af60..0x366b035` | 213 | 4 | 198 | **213** |
| `SubAccountTracker::is_sub_account` `0x366b040..0x366b0c6` | 134 | 2 | 127 | **134** |
| **Total** | **347** | **6** | 325 | **347 (2/2 complete FDEs, `relocations: null`)** |

## Observations (binary-backed)

Unlinked symbols per slot are re-derived from the rustc 1.95.0 object (`rebuild.py --recompile`):
`hash_user` (PLT32), `safe_map_find` (PLT32), one `.data.rel.ro` anonymous Location (PC32),
`core::panicking::panic_bounds_check` (GOTPCREL). Bindings, all derived before the two windows'
target bytes are read:

1. **`IndexMapCore::get_index_of` → `0x3ed25b0`** (indexmap 2.7.1, raw-equal foundation window).
   The unlinked source fixes the bucket layout: 20-byte key compared at `+0x08` (16 B) and `+0x18`
   (4 B), stride 48 (`lea (i,i,2); shl 4`). Of the 14 registered raw-equal held-out
   `IndexMapCore::get_index_of` windows, exactly one has this layout.
2. **Hash → `0x4717440`** (raw-equal `RandomState`/`DefaultHasher` 20-byte address hash). All
   **325/325** held-out direct calls of `0x3ed25b0` (both vaults sites excluded) are immediately
   preceded, within 64 B, by a direct call to `0x4717440`. The near-identical hash copies
   `0x2b6e540`, `0x47175b0` and `0x4ef4560` never pair with it.
3. **`panic_bounds_check` GOT slot → `0x64df620`**: the unique `.got` `R_X86_64_RELATIVE` entry whose
   addend is the raw-equal held-out window `0x1680cbf` (`core::panicking::panic_bounds_check`).
4. **Location → `0x6493b30`** = `{z_vendor/indexmap/src/map.rs, 762, 26}`. Column 26 is
   `let entry = &self.as_entries()[i];` in public indexmap 2.7.1 `IndexMap::get` (public line 716;
   the vendored copy is 46 lines longer). `.data.rel.ro` holds **5 identical** `map.rs:762:26` records
   (`0x641c660`, `0x644ac08`, `0x6461408`, `0x6493b30`, `0x649e918`). Only `0x6493b30`'s held-out
   reference span (`0x22ea0e0..0x5af5030`, 445 sites) contains the caller, and all 4 held-out
   `get_index_of` call sites followed within 256 B by a map.rs:762 Location use `0x6493b30`.

## Controls

- +8-byte shift of every destination fails both windows.
- Every alternative destination (other 13 get_index_of windows, 3 hash copies, 4 Location copies,
  adjacent GOT slots ±8) fails: 38/38.
- One-bit flip in each placed field fails: 6/6. Zeroing the placed fields recovers the unlinked
  compiler bodies exactly.

## Inferences and unknowns

- The Location choice and the hash choice rest on locality/pairing over held-out call sites, not on
  symbol information. Why the node keeps five identical Location copies (per crate or per CGU) is
  not established.
- The original `SubAccountTracker` field names and the vendored indexmap patch (46 extra lines) are
  not recovered. The same `hash → get_index_of` pair also appears in masked `risk` windows
  (`check_zero_balances`, `has_user_state`); they are left to the risk lane.
- This adds no new `.text` coverage and leaves the `vaults` `identity` gate false. 18 registered
  `vaults` windows still carry relocation masks (12 Serialize, 2 Debug::fmt, 4 JSON visit_str).

## Offline replay

```bash
p=research/work-items/RE-001-i3925-sub-account-lookup-relocations
(cd "$p" && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 "$p/rebuild.py" --recompile --check
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v tests/test_vaults_sub_account_lookup_relocations_115.py
```

No captured binary is executed. Requires rustc 1.95.0 (`--recompile` only), Python 3, capstone 5.0.7.
