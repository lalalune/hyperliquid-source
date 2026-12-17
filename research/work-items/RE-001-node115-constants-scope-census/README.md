# RE-001 node 115: constants scope census (partial; gate review input, issue 3929)

- **Task:** RE-001 (function map) and the audit issue 3929 gate review for `constants`, the component with the
  smallest open residual. No window is registered and no gate is changed.
- **Target:** Linux x86-64 node 115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data.
- **Claim status:** the anchor references are observations, confirmed by capstone. Scope membership is an inference.

## Method

`census.py` collects 10 anchors. Five are `core::panic::Location` structs in `.data.rel.ro` whose `R_X86_64_RELATIVE`
string is a `global_constants/src/*.rs` path. The other five come from
[RE-015-node115-constants-gate-closure](../RE-015-node115-constants-gate-closure/README.md): the AwsName name tables
`0x63f8788` and `0x6410ce8`, the f64 table `0x4671d0`, `STATIC_CONFIG` `0x64f06c0` and its GOT slot `0x64e0918`.
A numpy pass over `.text` treats every 4-byte position as a RIP disp32 with instruction tails of 4, 5, 6 and 8 bytes,
which gives 452 candidate sites in 349 FDEs. Capstone then disassembles each candidate FDE and keeps only real
RIP-relative operands that land in an anchor. `scope.py` forms the union of three sources: the 40-FDE CGU inventory
plus `Chain::fmt`, every registered `component=constants` window, and the FDEs that reference an own anchor
(a Location or a table). `STATIC_CONFIG`-only consumers are kept out of the scope.

## Observations (offline.log, census.json, scope.json; registry at the commit in offline.log)

- 195 FDEs (560,577 B) reference an anchor. 9 reference an own anchor and 186 only `STATIC_CONFIG`.
- Own-anchor FDEs: 8 of 9 are registered as constants, among them the AwsName serde visitors at `0x14bf120`,
  `0x14c07c0` and `0x14c12b0`, which lie outside the declared CGU. The 9th is `0x2e11b00..0x2e13c3a` (8,506 B, the
  validator-pair disconnect monitor), which inlines the `aws_name.rs:213:29` check. It is unregistered.
- Scope union: 80 extents / 52,888 B. 39 extents (29,732 B) lie outside the 40-FDE CGU. 79 are registered:
  77 as constants and 2 CGU drop-glue extents (`0x1775ee0`, `0x1776c20`) as foundation.
- `STATIC_CONFIG`-only consumers outside the scope: 182 FDEs / 536,273 B, 23 of them registered under other components.
- No registry window covers the f64 table, the two name tables or the global_constants Locations. The registry holds
  code windows only. Data identity is tracked outside it: [RE-015-node115-constants-cgu-data-identity](../RE-015-node115-constants-cgu-data-identity/README.md)
  matches the CGU `.rodata` block, the Location/vtable block `0x64111d8..0x6411450` and name table `0x6410ce8` (3,984 B, 0 mismatches).
- Source kinds of the 77 constants windows: 26 are `first-party clean-room rebuild (relocations placed)`, the
  placed-operand class under policy review.

## Owner of name table A and the f64 table (owners.py, owners.json)

RE-015-node115-constants-cgu-data-identity leaves the owner of `0x63f8788` and `0x4671d0` open. Observations:
no `R_X86_64_RELATIVE` relocation points into either table, and no raw disp32 candidate site for them lies
outside an FDE. The only capstone-confirmed code references come from constants windows: name table A from the
AwsName serde visitors `0x14bf120`, `0x14c07c0` and `0x14c12b0`, and the f64 table from
`static_config::scheduled_factor` `0x15474d0`. Inference: both tables belong to `constants`, in the CGU of those
visitors, not the 40-FDE CGU. Their bytes are not compared yet. A register-computed pointer reached through another
object would not show up in these checks.

## Gate review: constants identity (what is missing)

1. **Declared full scope.** The gate closure declares one 40-FDE CGU. The component has at least 39 more extents
   (monomorphised serde visitors, serializers, FDE twins, `STATIC_CONFIG` accessors). A scope declaration must name
   them. This union is a candidate, not a denominator: functions that touch no anchor and were never registered
   are invisible to it.
2. **Ownership of `0x2e11b00`.** Its only constants content is an inlined assert, so it belongs to the caller's
   component. The union overcounts by this extent.
3. **Data identity.** RE-015-node115-constants-cgu-data-identity closes 3,984 B of CGU data. Still open: name table
   `0x63f8788` and the f64 table `0x4671d0` (owner: constants, see above; bytes not compared), the `.rodata.cst4/.cst8` entries, the CGU GOT slots
   and the `STATIC_CONFIG` object. No data result is in the byte-window registry.
4. **Relocation policy.** 26 windows wait on the placed-operand review before they can count.
5. **Unwind/LSDA bytes** of the scope FDEs are not compared.

Conclusion: constants is not decidable for identity yet. Items 1, 3 and 4 block it.

## Reproduce

    python3 -B research/work-items/RE-001-node115-constants-scope-census/census.py   # compare with census.json
    python3 -B research/work-items/RE-001-node115-constants-scope-census/scope.py    # compare with scope.json
    python3 -B -m pytest -q tests/test_constants_scope_census_115.py
    bash research/work-items/RE-001-node115-constants-scope-census/run.sh > offline.log

Requires numpy and capstone (5.0.x). Verify mode reads `registry-subset.json` (the 102 windows these scripts use, copied from the live registry at `--write` time), so later registry growth does not turn the tests red. To refresh: `census.py --write`, then `scope.py --write`.

## Rule (h) follow-up (2026-12-17)

The pinned `registry-subset.json` holds two constants FDE component twins that are no longer registered: `node115-fde-comptwin-159d5e0` and `node115-fde-comptwin-24202c0` (25 B each). Their `.rodata` load at +14 reaches 0x45a0c0 and 0x5ed2ac, where the canonical window reaches 0x459e48 and 0x482104. RE-001-node115-foundation-fde-twins retired them under AGENTS rule (h) (`rule-h-component-before.json` there). The numbers above are a snapshot of the pinned subset, so they still count these two windows as registered. A rerun on a newer registry would count their extents as unregistered.
