# RE-007-i3916-risk-relocations-wave3 (`risk` #3916)

- **Component:** `risk` (#3916)
- **Target:** Linux x86-64 Node `#115`, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Zero-peeking enforcement:** `AuditedTextReader` (`target_text_reads_during_prediction = 0`, `11408` strictly disjoint non-S5 witnesses, `witness_vas ∩ target_vas == ∅`).
- **Pre- & post-promotion idempotent:** uses `ReplacedRows` + `#501` `SELF_EVIDENCE` skip guard.

## Summary

- **Windows upgraded:** `167` (`406,718 B`)
- **Relocations placed:** `338 / 338` (`0` mismatches = `100.00%` precision), `7,417` surviving
- **Net-new raw-equal bytes:** **`+1,319 B`** (`377,477 -> 378,796 B = 93.13%`)
- **Newly `100%` raw-equal windows:** `+0` (`0 B`)
- **`placed.bin` SHA-256:** `92eb8d6f9fed4e89c8411330afce8a7209ab1e5167d8cb2b40b70654afc6992e`
- **Tier breakdown:** `{"ctx10_6_ext": 94, "ctx12_8_ext": 19, "ctx16_12_ext": 11, "ctx16_12_int": 38, "ctx20_16_ext": 50, "tail12_ext": 8, "tail16_ext": 106, "tail16_int": 3, "tail8_ext": 9}`

## Reproduce & Verify

```sh
python3 -B -O research/work-items/RE-007-i3916-risk-relocations-wave3/rebuild.py --check
python3 -B -O -m unittest tests/test_risk_i3916_relocations_wave3_115.py -v
```
