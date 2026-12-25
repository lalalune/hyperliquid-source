# RE-009 #3910 · Blind relocation placement of six storage windows

- Component: `storage`.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Parsed, never run.
- Toolchain: rustc 1.95.0, thin LTO, overflow checks, x86-64 Linux. Nothing built is run.
- Claim: observation. The windows were already registered as equal outside relocations. This packet places the
  relocations. It changes no registry entry and no gate; the upgrade is ready for the owner of the shard.

## Result

Six windows, 3,000 bytes, equal #115 in every byte after placement ([records.json](records.json), [placed.bin](placed.bin)).

| Window | Bytes | Function | Harness | Fields by rule |
| --- | ---: | --- | --- | --- |
| `0x3d4bb90 0x3d4be10 0x3d4c090` | 639 each | final LtHash batch fold: contract, account, slot | `folds` | content 4, witness 2, sole 1 |
| `0x22b6220` | 609 | in-place snapshot row conversion | `snapshot-inplace` | content 8, sibling 2, sole 1 |
| `0x57c48f0` | 244 | key prefix and big-endian height | `archive-point` | content 9, unanimous 2 |
| `0x2f96fe0` | 230 | `DbAccountInfo` field name visitor | `tables` | content 1 |

## Method

The windows are `0xCC` in the image used for the lookups of [deep.py](../RE-009-node115-storage-4of4-dec24-raw-equal-wave3/deep.py).
The rule `sole` is that of [the fifth transport wave](../RE-006-node115-transport-4of4-dec24-raw-equal-wave5/README.md):
exactly one function of #115 has no reference other than from the placed window and is not named by another field, so it
belongs to the one open call. For the folds it is the Rayon `par_extend` of the same table.

`folds` compiles the three lanes of RE-009-i3910-checkpoint-folds, owned variant, without running its host tests. The
other harnesses are those of the unwind packets. No lock file names a registry.

## Limits

- `sibling` is a heuristic that assumes one copy per codegen unit, and `unanimous` holds only for the functions that could
  be read. Both occur only in `0x22b6220` and `0x57c48f0`. The windows were kept because they came out equal.
- The three folds have the same compiled code. Only the callee tells them apart.

## Not placed

`0x3d48680` also comes out equal, but one of three compiled instances has to be chosen for it, and only the masked field
says which ([wave 1](../RE-009-node115-storage-4of4-dec24-raw-equal-wave1/README.md)).

## Reproduce

    p=research/work-items/RE-009-node115-storage-4of4-dec24-raw-equal-wave5
    python3 -B $p/verify.py --self-test             # seconds, no compiler
    python3 -B $p/verify.py --rebuild --self-test   # 4 harnesses twice, about five minutes
    python3 -m unittest tests/test_storage_4of4_dec24_raw_equal_wave5_115.py

[offline.log](offline.log) is the output of the second command.
