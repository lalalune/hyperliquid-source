# RE-015 node #115 base latency observer record 0x1547530 (partial)

Status: **partial, not matched, superseded.** Since 2026-12-25 the window node115-foundation-latency-observer-record-1547530
(research/byte-windows/fp-foundation.json) uses the exact rebuild of RE-006-i3911-transport-dec24-observer-record. This packet
keeps the earlier linked body ours.bin (4887 B) of the default probe build, checked by extract.py --check.

Target: node #115 0x1547530..0x1548ba3 (5,747 B, 1,172 instructions, frame 0x238). It is reached only through the GOT slot
0x64e1010; callers.py finds 68 indirect call sites across the node and no direct call (offline.log), so it is shared base
crate code. It is attributed to foundation, which owns the functions it calls (Sample/Stats JSON line writers 0x14c34f0 /
0x14c3370, rotation 0x1546570, Liner::new 0x14c3b30, all registered under foundation). The census allocated it to the
constants part list by address proximity only.

## Observations (from the binary)

- Arguments: rdi = self (0x260-byte observer), xmm0 = value, rsi = count; returns at once when count is 0.
- Call order: Utc::now, VecDeque grow, RawVec grow_one, duration-from-seconds, NaiveTime add, NaiveDate add_days, sdallocx,
  rotation (rolled), sdallocx, Liner::new, stream release 0x154f2a0, put Sample 0x14c34f0, flush 0x14c3c90, sdallocx,
  signed_duration_since, deque collect 0x1540d80 (out of line, takes the two-slice iterator), signed_duration_since,
  sdallocx, deadline 0x1570f30, sdallocx, rotation, Liner::new, release, put Stats 0x14c3370, flush, then the cold
  insertion-sort and driftsort calls and the unwind pads.
- Every index and count multiply is saturating (jo -> usize::MAX): count * 50 when the scaled flag (+0x25c) is set, and
  n * 50 / 100, n * 95 / 100 (sample), n * 50, 90, 95 / 100 (stats). No panic_bounds_check or mul_overflow call exists in the node body.
- Sums are cleaned through an f64 class test: NaN, infinities and negative non-zero values become 0, zero and
  positive values pass; a running sum that is infinite is replaced by 2^64 (constant 0x459090).
  A pending or day sum in (-1e-15, 0) is taken as 0 and a negative one stops the report.
- The samples buffer is freed right after the median and p95 are read, before the elapsed time since the last report.
  The stats path needs at least 10 recent values (+0x58), collects and sorts them, computes elapsed since the day start,
  needs n >= 2, and reads the three percentiles with checked gets.

## Result (offline.log)

Default probe (probe-delta/base/src/histogram.rs, collect kept out of line): ours 4887 B / 971 instructions;
mnemonic LCS 511/1172; operand-exact LCS 220/1172; frame 0x238 (node) vs 0x218.

Variants (sweep.sh, each built and measured in offline.log):

| variant | bytes | insns | mnemonic LCS | exact LCS | frame |
| --- | --- | --- | --- | --- | --- |
| v4_baseline (state at the start of run 12) | 5430 | 1091 | 484 | 187 | 0x218 |
| v5_drop_samples_early | 5506 | 1111 | 530 | 183 | 0x218 |
| v6_nonneg_sums | 5585 | 1120 | 574 | 184 | 0x208 |
| v7_saturating_get | 5481 | 1113 | 537 | 210 | 0x208 |
| v8_saturating_scaled | 5482 | 1114 | 622 | 211 | 0x208 |
| default (v8 + collect inline(never)) | 4887 | 971 | 511 | 220 | 0x218 |

The default keeps the deque collect out of line as in the node. It has the higher operand-exact count but a lower mnemonic LCS
than v8, because the node is 200 instructions longer and places its blocks in another order.

## Inferences

- The behaviour of the rebuilt source agrees with every branch decoded above; the struct layout (offsets in
  probe-delta/base/src/histogram.rs) follows the loads and stores. The names (Histogram, Sample, Stats fields) come from
  the JSON line writers RE-012 already matched, not from strings in this function.
- The remaining gap is block placement and inlining: the node places the sample write before the percentile block, and
  inlines more of the stats arithmetic (8x and 4x unrolled sum and variance loops) than the probe.

## Unknowns

- How the original spells the f64 class test: a classify() match with a sign test made the body worse (
  tried in run 12 without a kept log, so no number is stated). The 0x20-byte frame gap.
- Whether the node's collect is a separate generic instantiation (SpecFromIter for Copied<vec_deque::Iter<f64>>);
  the probe forces it out of line with inline(never), which is a build device.

## Reproduce

~~~
P=research/work-items/RE-015-node115-base-latency-observer-record
$P/build.sh $OUT                       (prints the binary path)
$P/extract.py $OUT/target/release/hl   (rewrites ours.bin and records.json)
$P/extract.py --check                  (no build needed)
$P/sweep.sh $OUT                       (the variant table)
$P/callers.py                          (the 68 call sites)
~~~
