# RE-005 reuse callee audit (action-wire, #3912)

Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Follow-up to review finding RE010-REUSE-CALLEES / RE010-REUSE-LABEL-DEDUP (audit 2026-12-17). The RE-010
serializer and deserializer packets register one compiled body for several #115 FDEs ("reused for an
additional target copy"). Rule (h) only allows that when the copy calls the same functions as the copy
the build produced. Their `rebuild.py` never checked call destinations (`refers()` returns None for symbols).

## What this packet does

`audit.py` takes every first-party record of `RE-010-alt-action-serializers` and
`RE-010-alt-action-deserializers` that is not its own canonical (canonical = lowest address with the same
compiled body **and the same symbol**; the old key was the deduplicated `bodies.bin` offset alone, which
merged different functions with equal bytes, such as CreateSubAccountAction and RegisterReferrerAction).
For every call site the source resolves to a symbol it compares the canonicals callee with the copys
callee: same address, byte-identical FDE body, equal after masking rip-relative and rel32 branch
displacements, different FDE size, or different code. `table.json` holds every site (both callee
addresses, FDE sizes and SHA-256s). A copy fails when any site is `fde-size-differs`, `code-differs` or `no-fde`.

## Observations (all from `offline.log`)

- 2,106 non-canonical first-party records: 419 `fde-size-differs` (404,345 B), 48 `code-differs`
  (25,981 B), 1,126 `displacement-only` (575,570 B), 244 `same-address` (44,606 B), 269 without calls (10,046 B).
  These cover all records, registered or not.
- Applied to `research/byte-windows/fp-action-wire.json`: **164 windows withdrawn** whose source is an
  RE-010 `bodies.bin` (serializers 70 windows / 35,449 B, deserializers 94 windows / 57,537 B; 92,986 B in all).
  5 windows relabelled because their reuse label came from the offset-only key (0x2914170, 0x21d7a60,
  0x3b62920 now primary first-party; 0x25c1440, 0x25c17f0 now primary published-crate).
- 0x44b91b0 (OutcomeDeploy arm, 400 B) was one of the withdrawn copies; it is re-registered from
  RE-005-i3912-tagged-arm-newtype-fields, which built that copy itself (360/360 non-relocation bytes,
  callees checked per site there). Net withdrawn from the registry: 163 windows, 92,586 B.
- Both RE-010 `rebuild.py` now key `reused()` on (offset, symbol) and skip the failing copies in
  `register()` (reading `table.json`), so a rerun of `--write` does not bring them back.

## Update 2026-12-17: newer decoder record

`RE-010-alt-action-deserializers` got a larger record (9,254 functions). `table.json` still judges the first one, which is
kept here as `first-decoder-record.json` (the `comparison.json` of that packet at `a39a24faf9`). Figures and
acceptance rule are unchanged. For the newer record that packet runs `site()` itself, also for library records.

Update 2026-12-17 (later): `RE-010-alt-action-serializers` got a new record too (4,114 functions, `SpotDeployAction`
fix). The record judged here is kept as `snapshot/first-serializer-record.json` (the `comparison.json` of that packet at
`cbea137831`, stored with each compiled function once). The snapshot lies one directory down so that census scripts
which read every `records` list of a work item do not take it for a placement. That packet judges its new copies with
`site()` itself.

## Not changed (unknowns / held)

- 220 failing copies in `fp-action-wire.json` stay registered from other sources: 216 windows sourced
  from `RE-010-i3912-action-wire-relocations-wave1/placed.bin` (214 labelled reuse, 297,431 B), 2 from
  `RE-007-alt-serde-visitor-links/placed.bin`, 2 from `RE-005-i3912-multisig-rmp-serializers/rebuilt.bin`.
  The placed-operand windows are under the pending policy review and are left alone; the wave1 rebuild
  requires every one of its spans to be registered. `--census` lists every shard window on a failing copy;
  windows from other packets may come from their own builds of that copy and are **not judged** here.
- `displacement-only` copies are kept with this per-site table as the evidence the finding asked for.
  A displacement-only callee can still call different functions further down; that is not checked here.
- Medium finding RE010-CALLEE-IDENTITY-UNCHECKED (callee symbol identity for primary windows) is not addressed.

## Reproduce

```
python3 research/work-items/RE-005-node115-reuse-callee-audit/audit.py            # recompute, compare with table.json
python3 research/work-items/RE-005-node115-reuse-callee-audit/audit.py --withdraw # idempotent on the current shard
python3 research/work-items/RE-005-node115-reuse-callee-audit/audit.py --census
python3 -m unittest tests.test_action_wire_reuse_callee_audit_115
```
