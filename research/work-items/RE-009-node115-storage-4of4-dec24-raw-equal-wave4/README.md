# RE-009 #3910 · Blind relocation placement of two windows

- Component: `storage`.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Parsed, never run.
- Toolchain: rustc 1.95.0, thin LTO, overflow checks, x86-64 Linux. Nothing built is run.
- Claim: observation. The windows were already registered as equal outside relocations. This packet places the
  relocations. It changes no registry entry and no gate; the upgrade is ready for the owner of the shard.

## Result

| Window | Bytes | Function | Harness |
| --- | ---: | --- | --- |
| 0x1696db0 | 78 | `Display` of `RocksDbShard` | `db-shard-guards` of data wave 2 |
| 0x57c4620 | 240 | `Table::prefix_key` | `db-prefix-key` |

All of them equal #115 byte for byte after placement ([records.json](records.json), [placed.bin](placed.bin)).

## Method

The node image used for placement has every byte of the measured windows set to `0xCC`. Each relocation field is filled
from what its compiled symbol is, by the rules of `placer.py` (first transport wave) and `deep.py` (third storage wave):
content 9 fields, witness 3, near 2.

`near` and `sibling` are heuristics: they choose the copy nearest to the window or to another user of the symbol. Only the
final comparison shows that a choice is right.

## Limits

- 0x57c42d0 and 0x422f670 were tried and are not claimed: one and two of their fields are placed wrongly.

## Reproduce

    p=research/work-items/RE-009-node115-storage-4of4-dec24-raw-equal-wave4
    python3 -B $p/verify.py --self-test             # seconds, no compiler
    python3 -B $p/verify.py --rebuild --self-test   # 2 harnesses twice, about one minute
    python3 -m unittest tests/test_storage_4of4_dec24_raw_equal_wave4_115.py

[offline.log](offline.log) is the output of the second command.
