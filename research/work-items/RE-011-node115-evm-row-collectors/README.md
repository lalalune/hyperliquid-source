# RE-011: two vectors collected from hybrid maps

Task #3918, component `evm`. Linux x86-64 node #115 only: `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Question: what do `0x3d6bc30` (called from `0x434bda0`) and `0x3d6ff90` (called from `0x38e1760`) collect?

| FDE | Bytes | Raw equal | Relocations | Other differences |
| --- | ---: | ---: | ---: | ---: |
| `0x3d6bc30..0x3d6c08a` | 1,114 | 1,070 | 12 | 0 |
| `0x3d6ff90..0x3d70455` | 1,221 | 1,190 | 8 | 0 |

## Observed in the target

- Both take an iterator by pointer. Tag 2 is a ring with two spans; tags 0 and 1 are a tree iterator, advanced
  by `0x37caf60` and `0x37c3960`.
- `0x3d6bc30` has rows of 168 bytes with an 8-byte key. `0x4353990` gets two captured words, the key and the value,
  and returns 112 bytes, or the smallest signed value in the first word for a skipped row. The first kept row
  allocates space for four.
- `0x3d6ff90` has rows of 48 bytes: a 20-byte key, then a word and a date and time. Each output of 40 bytes is
  the word, the time in milliseconds since 1970 (zero if earlier) and the key. Space comes from the remaining length.

## Inferred

- The source is `iter().filter_map(..).collect()` and `iter().map(..).collect()` over the node's `L1Map`.
  The time is chrono's `NaiveDateTime`, converted with `timestamp_millis()`.
- The hybrid iterator's `next` has no `#[inline]`. ThinLTO then imports it from another unit, and the tree's
  `next` one level deeper stays a call. With `#[inline]` the tree's `next` was inlined in the loop
  (1,646 and 1,684 bytes).
- All names are ours.

## Build

rustc 1.95.0, `opt-level = 3`, overflow checks, ThinLTO, 4 codegen units for the harness crate. At 2, 3, 6, 8 and 16
units the tree's `next` was inlined. chrono 0.4.38, num-traits and autocfg are vendored copies; the lockfile
has no registry entries. The compared build uses an allocator shim with undefined `_rjem_*` symbols and no linker.
The second callers, the `walk` module and `sized` are harness devices that keep shared functions out of line.

```bash
python3 research/work-items/RE-011-node115-evm-row-collectors/verify.py --rebuild
python3 -m unittest tests.test_evm_row_collectors_115
```

## Checks and limits

- Complete `.eh_frame` FDEs. Every byte outside relocations is equal.
- Nine operands bind to distinct target addresses. Slots are checked with their RELATIVE values.
- 16 executed collections (both forms; 0, 1, 5 and 40 rows; times before and after 1970) give the rows of a
  separate Python model. No node code was executed.
- Seven negative controls are rejected.
- The filter `0x4353990` is not reconstructed: the harness has a placeholder with its signature, and the 160-byte
  value and the 112-byte output are opaque words apart from the leading string.
- Not compared: unwind data, LSDA and the final linked placement.
