RE-002 vendored-crates-p16 (#11389): SpotUserState rmp Serialize, two #115 copies, unmatched same-extent candidate
==========================================================================================================

Scope: `0x3bfed80..0x3bff1c5` and `0x4d78c10..0x4d79055` (1093 bytes each, complete #115 FDEs). Component `abci`:
both are called only from the SpotClearinghouse user-state writers (abci lead, 2026-12-24). Partial: NOT a match.

Observations (committed output, `offline.log`)
- The bin target of the committed `RE-002-node115-outcome-spec-pretty` harness, built with rustc 1.95.0 at 8 codegen units
  (`verify.py --rebuild`), contains two `<SpotUserState as Serialize>::serialize` instances with one 1093-byte body
  (`rebuilt.bin`) and the same 24 relocation sites.
- Against each #115 copy: 995 raw-equal bytes, 96 relocation-field bytes, 2 bytes differ outside relocation fields, at
  +0x11f and +0x120: #115 has `cmp byte [r14+0xb],0; je` before the key "b" `write_str`, the rebuild has `cmp byte [r14+0xb],1; jne`
  (same targets, same layout). The checks before keys "D" and "S" are `cmp ..,1; jne` in both.
- Relocation destinations are decoded from #115 itself; the check is only that one symbol never reaches two addresses in a copy.
- 997 one-byte corruption controls per copy move the differing count as expected.

Inferences
- The byte at `[serializer+0xb]` is rmp-serde `is_named` (struct-map config). The rebuild post-ThinLTO IR (`-C save-temps`,
  toolchain `llvm-dis`) has the same `load i8 !range; trunc nuw; br` shape for all three field checks, so the #115 difference
  for field "b" comes from a different IR shape or block order for that first field that this source does not give.

Unknowns / tried without change (all still 1093 bytes, same single difference)
- codegen units 5-12 and 14; harness feature `inline-maps` (5 and 8 units); rmp-serde 1.3.1 (8 units).

Reproduce: `python3 verify.py` (replay, no compiler) or `python3 verify.py --rebuild` (about 4 minutes).
