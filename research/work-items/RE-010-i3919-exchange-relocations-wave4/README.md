# RE-010-i3919-exchange-relocations-wave4 (`exchange` #3919)

- **Component:** `exchange` (#3919)
- **Target:** Linux x86-64 Node `#115`, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Zero-peeking enforcement:** `AuditedTextReader` (`target_text_reads_during_prediction = 0`, `14097` strictly disjoint non-S5 witnesses, `witness_vas ∩ target_vas == ∅`).
- **Pre- & post-promotion idempotent:** uses `ReplacedRows` + `#501` `SELF_EVIDENCE` skip guard.

## Summary

- **Windows upgraded:** `250` (`736,801 B`)
- **Relocations placed:** `512 / 512` (`0` mismatches = `100.00%` precision), `12,059` surviving
- **Net-new raw-equal bytes:** **`+1,941 B`** (`690,255 -> 692,196 B = 93.95%`)
- **Newly `100%` raw-equal windows:** `+0` (`0 B`)
- **`placed.bin` SHA-256:** `aac569296dc9d44c128f79ea48feebfad69fcef59e3eb53c85b08e4d23992905`
- **Tier breakdown:** `{"ctx10_6_ext": 144, "ctx12_8_ext": 51, "ctx16_12_ext": 23, "ctx16_12_int": 56, "ctx20_16_ext": 37, "tail12_ext": 31, "tail16_ext": 155, "tail16_int": 6, "tail8_ext": 9}`

## Reproduce & Verify

```sh
python3 -B -O research/work-items/RE-010-i3919-exchange-relocations-wave4/rebuild.py --check
python3 -B -O -m unittest tests/test_exchange_i3919_relocations_wave4_115.py -v
```
