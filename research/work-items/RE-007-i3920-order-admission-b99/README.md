# RE-007-i3920-order-admission-b99: order admission check 0x2753840 and copy 0x5aed270 (partial, unmatched same-extent candidates)

Status: **partial**. Two node 115 functions, 554 B each (complete .eh_frame FDEs 0x2753840..0x2753a6a and
0x5aed270..0x5aed49a), are rebuilt from one source at the same length with the same two relocation fields.
Outside relocations **2 bytes differ** in each (offsets 473 and 477): node 115 has `cmp r12,0x270f; ja`, the
rebuild `cmp r12,0x2710; jae`. Both are registered as unmatched same-extent candidates, not as matches.
All numbers are in [offline.log](offline.log).

## Observations (from node 115)
- The two extents are equal outside the two GOT-relative call fields (check_cross slot 0x64e5a90 and memcmp
  slot 0x64dfb50 at offsets 252..255 and 318..321).
- The code is the one described in [RE-007-node115-hip3-order-check](../RE-007-node115-hip3-order-check/README.md)
  for 0x5aed4a0, except for one displacement: the mode byte passed to 0x4488820 is read from the stack-passed
  state pointer at +0xb99 (0x5aed4a0 reads +0x1709).
- Direct callers: 0x2753840 from 0x22e585a, 0x2894a69, 0x2d3a24e; 0x5aed270 from 0x517aa38, 0x57ca11a, 0x5a215fe.
  In RE-001-node115-function-owners/owners.tsv the callers belong to 0x22e56a0 dex-registry, 0x28946b0 assets,
  0x2d3a160 dex-registry, 0x517a670 assets, 0x57c9f60 dex-registry and 0x5a21510 dex-registry.

## Inferences
- The source in probe/l1/src/lib.rs is the RE-007-node115-hip3-order-check source with the state padding changed
  to 0xb99. Field and type names are stand-ins; only offsets, widths and control flow are observed.
- Attribution: owners.tsv lists 0x2753840 as lead component:exchange (inventory rule), so that window is filed under
  exchange. 0x5aed270 has no owner row of its own; two of its three callers are dex-registry, so it is filed under
  dex-registry. The twin 0x5aed4a0 is filed under orderbook by its own packet; the real owner of this check
  is not established.

## Controls (offline.log)
- `--cfg and_guard` (short-circuit zero-size guard), `--cfg plain_wire` (wire id without the cold hint, 550 B) and
  `--cfg mode_1709` (the state offset of the twin) each compile to a body further from both targets than the probe.

## Unknowns
- The source spelling that makes rustc 1.95.0 emit `cmp r12,0x270f; ja` for the first wire-id test. The same two
  bytes are open in RE-007-node115-hip3-order-check (0x5aed4a0) and RE-001-i3925-p01-perp-px-check (0x366c160).
  Spellings tried in a scratch lab (asset > 9_999, asset >= 10_000, match ranges, Option and checked_add forms,
  other cold_path placements) are not part of this evidence and did not close it.

## Reproduce
`python3 verify.py` checks the committed bodies and relocation fields; `python3 verify.py --rebuild` also compiles
the probe (rustc 1.95.0, release, codegen-units 16, ThinLTO, overflow checks) and the three controls.
