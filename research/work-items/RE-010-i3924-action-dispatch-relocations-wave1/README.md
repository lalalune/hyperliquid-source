# RE-010-i3924-action-dispatch-relocations-wave1

- **Target artifact:** Linux x86-64 Node `#115` (`artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).
- **Component / Issue:** `action-dispatch` (`#3924`).

## Scope & Strict Zero-Peeking Summary

- **Upgraded registered first-party `action-dispatch` windows:** `121` (`113,092 B` total across `1` shard(s))
- **Strictly zero-peeking relocations placed:** `714` (`0` mismatches, `0` non-reloc diffs)
- **Net newly raw-equal bytes:** **`+2,581 B`** (`109,062 B -> 111,643 B`)
- **Newly `100.00%` raw-equal windows:** **`+10`** (`1,892 B`)
- **Zero-peeking provenance:**
  - `target_text_reads_during_prediction = 0`
  - `witness_target_overlap = 0` (`17` held-out disjoint template-twin witnesses across `17` families + `116` disjoint registered ELF/symbol anchor windows; `(twin_witness_vas | elf_anchor_vas) ∩ target_vas == ∅`)
  - Pre-/post-promotion idempotent via dynamic `(start, end)` lookup in `byte_progress.load_registry(ROOT)` and `masked_source_sha256` verification.

## Verification

```bash
python3 -O -B research/work-items/RE-010-i3924-action-dispatch-relocations-wave1/rebuild.py --double-build --stage
python3 -O -B -m unittest tests/test_action_dispatch_i3924_relocations_wave1_115.py
```
