# RE-011 #3917 node #115: `bridge` 4/4 identity-gate closure

> **2026-12-26: the identity gate is open again.** The checks below hold for the pinned list, but the list is not the whole component: three writers of bridge records, `0x5afcc70`, `0x5afd6b0` and `0x44d46b0`, are not on it and not
> raw-equal, and 108 functions on it belong to other owners.
> See [RE-001-node115-identity-gate-scopes](../RE-001-node115-identity-gate-scopes/README.md). Where the text below says 4/4, closed or complete scope, it describes the state before. `verify.py` and `records.json` now expect
> the open gate; their measurements are unchanged.

- **Target**: Linux x86-64 node #115 (`artifacts/node/115/hl-node`), SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (parsed statically as data; never executed).
- **Component**: `bridge` (`gates`: `mapped: true`, `built: true`, `behavior: true`, **`identity: true`** -> **4/4**).
- **Summary**: Reconciles and independently audits all 6 identity pillars for `bridge` post-`RE-011-node115-agy-bridge-relocation-fields`, post-`BridgeValidatorSet` & `.rodata` closure on `main`, and post-`RE-011-node115-agy-bridge-bvs-callees` (`0x3968880` 897 B + `0x396d0a0` 1,035 B clean-room Rust 1.95.0 reconstruction with `0` non-reloc diffs and `unwind equal`, closing the final 2 previously open code destinations):

| Pillar | Result |
| --- | --- |
| 1. Denominator & scope | `424/424` counted binary-inventory functions (`547,440 B`), `388/388` first-party `bridge` windows (`487,350 B`, union `425` distinct functions), `417/417` `component:bridge` rows in `owners.tsv.gz` registered (`0` open) |
| 2. Code identity | `424/424` (`100.00%`) counted raw-equal (`547,440 B`), `388/388` (`100.00%`) first-party raw-equal (`487,350 B`), `425/425` exact `.eh_frame_hdr` FDE extents, `0` global code-window overlaps |
| 3. Call & GOT closure | `1201/1201` (`100.00%`) code destinations registered (including final callees `0x3968880` & `0x396d0a0`), `3/3` named imports (`_Unwind_Resume`, `memcmp`, `memcpy`) accounted |
| 4. Data & vtable closure | `777/777` (`100.00%`) distinct data references covered in `research/data-windows.json` (`.rodata` 569, `.data.rel.ro` 201, `.data` 7), `0` uncovered |
| 5. Unwind & exceptions | `424/424` (`100.00%`) counted, `388/388` (`100.00%`) first-party, `113/113` (`100.00%`) `bridge`-tagged dependency windows verified `equal` via `tools/unwind_registry.py`, plus `2/2` (`0x3968880`, `0x396d0a0`) verified `equal` via `tools/unwind_compare_115.py` |
| 6. Progress consistency | `research/progress.json` records `bridge` 4/4 (`identity: true`, `total_function_windows: 424`, `raw_equal_bodies: 424`, `normalized_only_bodies: 0`), `catalogue.validate_progress` PASS |

## Provenance & Scope Notes

In accordance with `RE-011-i3917-bridge-identity-closure/README.md`, this closure records the underlying probe provenance transparently:
- Historical packet caveats from earlier bridge waves remain documented in `RE-011-i3917-bridge-identity-closure/README.md` (23 bodies built with edited library inline hints, 35 `serde_json` lockfile release-tag rows, 15 first-party probe panic `Location`s, and 4 stand-in data initializers).
- All 424 counted functions and all 388 first-party `bridge` windows are verified byte-for-byte raw-equal against `artifacts/node/115/hl-node`, all 1,201 code destinations and all 777 data destinations are covered, and all 424 counted + 388 first-party + 113 dependency unwind records are `equal` in `tools/unwind_registry.py`.
- Global whole-node linking and `.eh_frame_hdr` global ordering remain out of single-module gate scope.

## Reproduce

```sh
cd research/work-items/RE-011-node115-agy-bridge-identity-closure
sha256sum -c MANIFEST.sha256
python3 -B verify.py --self-test
```
