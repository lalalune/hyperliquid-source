# RE-012-i3927-node-runtime-first-party-logic-wave11

## Target

- **Binary:** `artifacts/node/115/hl-node` (Linux x86-64 `hl-node #115`, `105,896,032` bytes)
- **SHA-256:** `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Issue / Component:** `#3927` (`node-runtime`)

## Summary

Clean-room `#![forbid(unsafe_code)]` Rust 1.95.0 reconstruction of **31 brand-new, strictly disjoint first-party `node-runtime` FDEs (`+19,956 B`)** across **11 pure-stdlib templates** (`opt-level = 3`, `overflow-checks = true`, `lto = "thin"`, `codegen-units = 16`, `tikv-jemallocator = "=0.6.0"`):

- **Non-relocation bytes:** `17,188 / 17,188 B` exact (**`0` non-relocation diffs**).
- **Zero-peeking relocation placement:** `490 / 692` relocations placed (`202` masked) -> **`19,254 / 19,956 B` (`96.48%`) byte-for-byte raw-equal** (`+1,774 B` placement gain over unlinked bodies).
- **Newly 100.00% raw-equal FDEs:** `5 / 31` (`1,323 B`).

### Template Breakdown

| Slot | Reconstructed Type | FDEs | Size | Total Bytes | Placed Relocs | 100% Raw-Equal |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: |
| `drop_s1342` | `drop_in_place::<S1342>` | 3 | 1,342 B | 4,026 B | 138/159 | 0/3 |
| `drop_s998` | `drop_in_place::<S998>` | 4 | 998 B | 3,992 B | 71/168 | 0/4 |
| `drop_s881` | `drop_in_place::<S881>` | 2 | 881 B | 1,762 B | 32/46 | 0/2 |
| `drop_s776` | `drop_in_place::<S776>` | 3 | 776 B | 2,328 B | 77/87 | 0/3 |
| `drop_s737` | `drop_in_place::<S737>` | 2 | 737 B | 1,474 B | 42/44 | 0/2 |
| `drop_s662` | `drop_in_place::<S662>` | 2 | 662 B | 1,324 B | 18/54 | 0/2 |
| `drop_s584` | `drop_in_place::<S584>` | 1 | 584 B | 584 B | 7/8 | 0/1 |
| `drop_s583` | `drop_in_place::<S583>` | 2 | 583 B | 1,166 B | 34/38 | 1/2 |
| `drop_s327` | `drop_in_place::<S327>` | 4 | 327 B | 1,308 B | 28/32 | 0/4 |
| `drop_s313` | `drop_in_place::<Option<Pair176Vec296>>` | 4 | 313 B | 1,252 B | 27/40 | 0/4 |
| `drop_s185` | `drop_in_place::<S185>` | 4 | 185 B | 740 B | 16/16 | 4/4 |

## Zero-Peeking Relocation Discipline

Phase 1 resolves and freezes every placed destination VA **before** reading any target `node-runtime` `.text` byte:
1. Pure ELF `.rela.plt` + `.plt` (`_Unwind_Resume@plt`).
2. Held-out non-`node-runtime` (`foundation`) windows uniquely inverted through `.rela.dyn` `R_X86_64_RELATIVE` into `.got` (`_rjem_sdallocx`, `panic_in_cleanup`, `got_drop_string`).
3. Held-out registered non-`node-runtime` direct callees from the sharded registry (`136` witnesses).

All remaining intra-`node-runtime` callees and unpinned GOT entries stay honestly masked in `records.json`.

## Verification

- `PYTHONDONTWRITEBYTECODE=1 python3 -O research/work-items/RE-012-i3927-node-runtime-first-party-logic-wave11/verify.py --double-build --rust-tests`
- `PYTHONDONTWRITEBYTECODE=1 python3 -O -m unittest tests/test_node_runtime_i3927_first_party_logic_wave11_115.py -v`

## Rule (h) retired witnesses (RE-001, 2026-12-17)

Two held-out direct witnesses, `node115-fde-comptwin-2a94bb0` and `node115-fde-comptwin-2c836d0`, were FDE component twins of the consensus window `node115-fp-i3926-consensus-w1-2777090`. Their call at +16 reaches 0x2474870 where the canonical reaches 0x2474d20, so RE-001 retired them under AGENTS rule (h) (`research/work-items/RE-001-node115-foundation-fde-twins/rule-h-component-before.json`). The functions still start at those FDE addresses. `verify.py` takes the start from the retired record and checks the canonical component is not node-runtime. Placed destinations, records.json and placed.bin are unchanged. This packet places predicted operands and stays under the rule (g) policy review.
