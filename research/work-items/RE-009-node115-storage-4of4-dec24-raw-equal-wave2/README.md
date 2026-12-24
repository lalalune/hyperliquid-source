# RE-009 #3910 · Blind relocation placement of two storage iterators

- Component: `storage`.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Parsed, never run.
- Toolchain: rustc 1.95.0, thin LTO, overflow checks, x86-64 Linux. Nothing built is run.
- Claim: observation. No code window is registered or changed and no gate changes.

## Result

`0x51eb7f0` and `0x51ebd90`, 1438 bytes each, equal #115 in every byte after their 82 relocation fields are filled in
from the hub probe of RE-009-i3910-table-entry-count ([records.json](records.json), [placed.bin](placed.bin)). The
registry holds both with masked fields at fd0f068803. Method and checker are those of
[the first wave](../RE-006-node115-transport-4of4-dec24-raw-equal-wave1/README.md): the windows are `0xCC` in the image
used for every lookup.

[rules.py](rules.py) adds lookups that replace guesses by content:

| Lookup | Basis outside the windows |
| --- | --- |
| librocksdb C functions | the registered native-library window of the name. `rocksdb_readoptions_create` has only its cold part 0x5d34c79 registered; one function of #115 branches to it, 0x5d34c90 |
| merged strings | the linker keeps one copy of a NUL-terminated string of `.rodata.str1.1`; only the merged range is searched |
| panic locations of vendored crates | line, column and path below the crate; the crate folder is `z_vendor/<name>` in #115 |
| vtables of local functions | entries that name a function by section and offset are followed too |

## Limits

- 22 of the 82 fields use a near rule (14 `near`, 8 `near-ref`). These are heuristics, right for about four in five
  fields in the trial of the first wave. The windows were kept because they came out equal.
- The harness static `STARTUP` stands for the cached argument cell at 0x64f01c0, which
  RE-001-node115-foundation-build-mode describes. That address is an input. It fills six fields, which the output counts
  as `content`.

## Not placed

The evm iterators `0x3704210 0x3704880 0x3704e80` keep two fields open each that a near rule gets wrong; `0x3704210`
also needs the right `row_prefix` instance.

## Reproduce

    p=research/work-items/RE-009-node115-storage-4of4-dec24-raw-equal-wave2
    python3 -B $p/verify.py --self-test             # seconds, no compiler
    python3 -B $p/verify.py --rebuild --self-test   # the harness twice, about a minute
    python3 -m unittest tests/test_storage_4of4_dec24_raw_equal_wave2_115.py
