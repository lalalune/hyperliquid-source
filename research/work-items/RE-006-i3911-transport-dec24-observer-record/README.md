# RE-006 #3911 · Latency observer record, 0x1547530 (5,747 B)

Owner: `foundation` (#3906): shared base crate code, reached only through GOT slot `0x64e1010`. It was on the #3911 list of
open functions. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
Static comparison only. Neither the capture nor the probe is run. No gate change.

This completes [RE-015-node115-base-latency-observer-record](../RE-015-node115-base-latency-observer-record/README.md)
(4,887 B, not matched). Its reading of the function and its struct offsets were the starting point.

## Result

| FDE | Bytes | Raw equal | Bound relocations | Equal constants | Other differences |
|---|---:|---:|---:|---:|---:|
| 0x1547530..0x1548ba3 | 5747/5747 | 5483 | 67 | 33 | 0 |

Filling each compiler relocation with its #115 destination reproduces the #115 bytes exactly. The FDE instructions and
exception table agree (`check_unwind` on `--rebuild`).

## Registration is open

**This window is not registered and not counted yet.** `research/byte-windows/fp-foundation.json` still holds the unmatched
candidate `node115-foundation-latency-observer-record-1547530` for the same range, and the registry refuses overlaps. That
shard belongs to another worker, so this change leaves it alone. To register: remove that one candidate and add
[window.json](window.json) as a shard, with `records.json` and `rebuilt.hex` pinned in `evidence_sha256`.

## What the source shows

- A window sum in (-1e-15, 0) counts as zero. The tiny case tests the divisor itself; the other case tests sign and
  divisor together. Both then share one division.
- Counts are added with a carry test and saturate. A sampled observer multiplies the count by 50.
- The largest value is read after the standard deviation and before the percentiles are checked.
- The report is due when the last report time plus the interval is before now, or when there was none.

## Constructs that only steer the compiler

These are **not claimed to be in the original source**. They emit no instruction of their own. Without any one of them the
bytes differ, so each has a rejected control in [records.json](records.json):

| Construct | Without it |
|---|---|
| `compiler_fence` on the "sum not finite" exit of the work fraction | 5,747 B, other bytes |
| `compiler_fence` on the "tiny sum, small divisor" exit | 5,790 B |
| finite test bound to a name first | 5,747 B, other bytes |
| window length read as a word at +0x70, with an upper bound | 5,763 B |
| window totals updated in another codegen unit | 6,314 B |
| `cold_path` on the percentile overflow / on the empty window | 5,719 B / 5,747 B, other bytes |

What the fences stand for is known more closely. In the optimized IR of the plain helper it is enough to put the block of the
tiny case directly before the block where the exits meet: every instruction then agrees with #115, with no fence (jump targets
and addresses were not compared in that experiment). About 31,400
distinct spellings of the helper were compiled and none gives that order, so the original form is unknown. `work_fraction` is a
separate copy of `ratio` only to carry the fences; one helper is likely.

The word read at +0x70 relies on the `Vec` layout of rustc 1.95.0, which the language does not guarantee. Do not reuse it.

## Assumptions and limits

- Our object has one small-sort copy per sort call; #115 calls one function, `0x14c71f0`, for both. The check allows
  this one case and otherwise requires one destination per symbol and one symbol per destination.
- `daily_liner.rs`, `record_writer.rs`, `frame.rs` and `clock/` are stand-ins for the callees. No callee is credited here.
- `codegen-units = 16` is written out; the node's own partition is not established. Names are descriptive.

## Reproduce

    python3 -B research/work-items/RE-006-i3911-transport-dec24-observer-record/verify.py --self-test --rebuild

Two clean offline builds, each with an empty `CARGO_HOME`, from vendored sources (no registry entries in `Cargo.lock`), plus
the source controls; about 30 seconds. Output: [offline.log](offline.log).
