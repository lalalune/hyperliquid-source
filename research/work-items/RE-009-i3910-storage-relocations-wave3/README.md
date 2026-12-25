# RE-009-i3910-storage-relocations-wave3

Independent zero-peeking relocation placement (Wave 3) for **109 registered
`storage` (`#3910`) twin windows (`26,238 B`)** in Linux x86-64 **Node #115**
(`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

## Summary

- **Upgraded windows:** `109` registered `storage` windows (`26,238 B`) across
  `RE-001-node115-upper-twins` (`58`), `RE-001-node115-foundation-fde-twins`
  (`41`), and `RE-001-node115-upper-twins-2` (`10`).
- **Relocations placed zero-peeking:** **`384 / 496`** (`+1,536` newly raw-equal
  relocation bytes, **`0` mismatches**, `100.00%` precision). Refreshed 2026-12-22: the
  `.got` RELATIVE targets come from the live registry, and a newly registered `foundation`
  window let 2 more fields of `0x51c3190` be placed (was 382 / 1,528 B); no other record changed.
- **Newly 100.00% raw-equal `storage` windows:** **`58 / 109` (`+17,078 B`)**.
- **Strict zero-peeking & disjointness:** Every target window is predicted solely
  from its strictly disjoint held-out root witness (`33` unique root witnesses,
  `witness_vas ∩ target_vas = ∅`), resolving only ELF-proven cross-CGU-invariant
  targets (`.plt` stubs, `.got` `R_X86_64_GLOB_DAT`, `.got` `R_X86_64_RELATIVE`
  to non-monomorphized `foundation` runtime/native/std/alloc symbols, and unique
  4-byte-aligned `.rodata` PIC jump tables). Target window `.text` bytes are
  never read during prediction.
- **Post-promotion safe:** Pre-promotion immutable source/relocation pointers
  are pinned in `inputs.json` so `rebuild.py` and the test suite remain
  bit-identical before and after sharded `research/byte-windows/*.json`
  promotion.

## Reproduction

```bash
python3 -O -B research/work-items/RE-009-i3910-storage-relocations-wave3/rebuild.py --self-test
python3 -O -B -m unittest -v tests/test_storage_i3910_relocations_wave3_115.py
```

Later owner change: 10 of the 109 windows, EVM wire field visitors, are registered as `evm` since
[RE-009-i3910-storage-owner-audit](../RE-009-i3910-storage-owner-audit/README.md). `rebuild.py` and the test take
the owner from the registry; the placement and the byte counts above are unchanged.
