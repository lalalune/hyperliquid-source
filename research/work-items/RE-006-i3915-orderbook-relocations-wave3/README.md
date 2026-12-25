# RE-006-i3915-orderbook-relocations-wave3 (`orderbook` #3915)

- **Component:** `orderbook` (#3915)
- **Target:** Linux x86-64 Node `#115`, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Zero-peeking enforcement:** `AuditedTextReader` (`target_text_reads_during_prediction = 0`, `13658` strictly disjoint non-S5 witnesses, `witness_vas ∩ target_vas == ∅`).
- **Pre- & post-promotion idempotent:** uses `ReplacedRows` + `#501` `SELF_EVIDENCE` skip guard.

## Summary

- **Windows upgraded:** `294` (`533,808 B`)
- **Relocations placed:** `623 / 623` (`0` mismatches = `100.00%` precision), `9,736` surviving
- **Net-new raw-equal bytes:** **`+2,312 B`** (`495,672 -> 497,984 B = 93.29%`)
- **Newly `100%` raw-equal windows:** `+0` (`0 B`)
- **`placed.bin` SHA-256:** `a1528cfc694fa9c89a6dc721536f71892d3a262137a814ee1f4ad53184001028`
- **Tier breakdown:** `{"ctx10_6_ext": 168, "ctx12_8_ext": 43, "ctx16_12_ext": 46, "ctx16_12_int": 85, "ctx20_16_ext": 50, "tail12_ext": 28, "tail16_ext": 191, "tail8_ext": 12}`

## Reproduce & Verify

```sh
python3 -B -O research/work-items/RE-006-i3915-orderbook-relocations-wave3/rebuild.py --check
python3 -B -O -m unittest tests/test_orderbook_i3915_relocations_wave3_115.py -v
```
