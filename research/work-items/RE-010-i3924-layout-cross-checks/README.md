# Dispatch layout cross-checks (#3924)

Linux node #115. Static comparison of the existing childvault,
setglobal and l1vote Rust objects. No build or program execution is
needed for this replay. It does not establish source equivalence of
the callee bodies, original link order, ownership or an acceptance gate.

| Family | Copies | Size per copy | Fields per copy | Additional equal bytes |
| --- | ---: | ---: | ---: | ---: |
| Child vault | 2 | 1,590 | 21 | 166 |
| Global settings | 3 | 2,801 | 33 | 381 |
| L1 vote | 3 | 1,643 | 31 | 356 |

The three comparisons start from the rebuilt.hex files under the
RE-010-i3924-ad23 work items. The code selects compiler slices, checks
their digests and uses only relocation offset, kind, addend and symbol.
The central object where present equals the lower layout. The larger
layout increments three, three and six 32-bit offsets respectively by
0xb70. No bytes of the compiler objects are patched to obtain that test.

The linker computes S + A − P at each disjoint, zero-filled field.
For each copy it receives the other copies only. The following rules
were developed after examining the captured target and its prior
comparisons. This is target-assisted placement.

- **169 shared fields.** Pair by field ordinal, requiring equal symbol,
  position, kind and addend. For triplets both peer destinations must
  agree. For a GOT operand the destination is the slot.
- **51 registered calls.** A fixed map in verify.py selects among 26
  registered helper destinations. Check each complete target extent
  against its registered source digest. This map is a measured binding,
  not a prediction from the object alone.
- **Nine jump-table fields.** Each vote handler has two consecutive
  seven-entry tables. Scan aligned read-only data for a unique start
  with the 14 compiler branch offsets. The third reference uses addend
  24, placing it 28 bytes after the first two.
- **Five layout-specific calls.** The flush-update packet identifies
  the lower and upper netting paths. Check the direct flush call in each.
  The settings audit identifies three functions using the same slot
  for the field at +128. The central, recording and timed assignment in
  increasing address order is empirical. Check the slot references.

The result is 16,512/16,512 equal bytes after placement. The original
compiler slices and fields remain available through prior_candidate.
No new comparison windows are counted.

## Replay

From the repository root with the pinned capture available as data

```sh
python3 -B research/work-items/RE-010-i3924-layout-cross-checks/verify.py
python3 -B tools/run_tests.py tests --only tests/test_dispatch_layout_cross_checks_115.py
```
