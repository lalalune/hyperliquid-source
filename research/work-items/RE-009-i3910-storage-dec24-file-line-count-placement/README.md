# RE-009 #3910: blind relocation placement of the line count 0x1500e50

- Component of the registered row: `foundation` (`base::fu::file_n_lines`), relocation-qualified.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Parsed, never run.
- Toolchain: rustc 1.95.0, thin LTO, overflow checks. Nothing built is run.
- Claim: observation. No registry row and no gate changes.

## Question and result

[RE-009-i3910-storage-dec24-file-line-count](../RE-009-i3910-storage-dec24-file-line-count/README.md) read the 20
relocation destinations from #115 and checked them. Do they also follow without reading the window? Yes: with the window
blinded, the rules place all 20 fields and all 1,083 bytes equal #115 ([records.json](records.json),
[placed.bin](placed.bin)).

| Rule | Fields | Basis |
| --- | ---: | --- |
| `content`, `witness`, `unanimous`, `near` | 11, 4, 1, 1 | as in [raw-equal-wave3](../RE-009-node115-storage-4of4-dec24-raw-equal-wave3/README.md) |
| `joined` | 2 | the constants at +0x3c and +0x51 have several copies in `.rodata`; the two joined occur once |
| `bracket` | 1 | +0x348, `anyhow::__private::format_err`: 14 functions have its code; the nearest field before and the nearest after the window both name 0x150d950 |

## Limits

- `near` (+0x38b, the `ParseIntError` conversion, seven copies) and `bracket` are heuristics, not proofs. `bracket` was
  measured by leaving out one user at a time over 38 families of equal functions in #115: 21,828 of 21,851 answers were
  right within its 16 KiB limit (7,735 of 7,750 between 4 and 16 KiB, 14,093 of 14,101 below 4 KiB). Wider spans are
  worse (0.93 to 0.98), which is why there is a limit. That measurement is not part of the packet's replay.
- One harness static stands for the cached argument cell at 0x64f01c0 (see `CELLS` in [verify.py](verify.py)).
- The row in `fp-foundation.json` belongs to another worker's shard and is not edited here.

## Reproduce

    p=research/work-items/RE-009-i3910-storage-dec24-file-line-count-placement
    python3 -B $p/verify.py --rebuild --self-test   # two builds with an empty CARGO_HOME, 19 rejected corruptions
    python3 -m unittest tests/test_storage_i3910_dec25_file_line_count_placement_115.py

[offline.log](offline.log) preserves the original run with 16 controls. The current replay also checks the
joined offset and rejects a change of constant that preserves the address at +0x3c or +0x51.
