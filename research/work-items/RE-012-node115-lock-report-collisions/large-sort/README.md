# RE-012 #3911 | Large lock-delay reports preserve tie order

Transport, Linux x86-64 node #115, ELF virtual addresses in hex.
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree `79648d86f335981a5ee2f938c6cb4c01078eadef`.

**For 21 or more rows the last drained instance of a rendered name wins.**
The [parent packet](../README.md) established last-in-run replacement at
477c6b0 but left the large sort open. The threshold counts rows before
collapse, including duplicates. This finding gives no chronological priority.

## Static trace

[Selected bytes and complete helper comparisons](offline.log) start from
the vector returned at 476be55. The branch at 476bf18 compares RSI with
21 unsigned. The high arm calls through 64eb170 at 476bf37 then jumps back
to 476be78 for collapse. RELATIVE resolves the slot to 476cbd0, which
passes scratch and the flag n < 65 to 47865b0. Its four calls through
64eb198 resolve to 476e8a0, including deferred sorts on either side of a
merge and the final unsorted run.

**Comparator.** At 478679a the second 48-byte row supplies its pointer
and length at +38/+40, the first at +8/+10. Subtract the lengths in
that order, select the unsigned minimum as count, call memcmp via
64dfb50, then replace the difference with the sign-extended return
only if nonzero. The sign tests implement unsigned byte lexicographic
order with a shorter equal prefix first. Valid string lengths fit isize.
The same pattern feeds the partition, insertion and merge decisions.
Neither capacity nor any of the 24 payload bytes breaks a tie.

## Why equal names cannot cross on normal return

* **Runs.** At 47867d2 only a negative second-versus-first comparison
  starts descent. The descending scan stops on nonnegative at 47868ac.
  Consequently the reversal at 4786920 exchanges whole rows only within
  a strictly decreasing run. Equality continues the ascending scan at
  478682c. A short run can be deferred without moving rows.
* **Adjacent merges.** 4786a36 pops the preceding run. 4786a80 subtracts
  the combined length from the consumed count to locate the pair.
  Two deferred runs fitting scratch can simply concatenate. Otherwise
  pending sorts precede buffering the shorter side at 4786bb4. For
  left length <= right length, 4786c9d compares right against buffered
  left, and 4786cb3 takes left on equality into the next low slot.
  In reverse, 4786bf0 compares buffered right against left and 4786c0b
  takes right on equality into the next **high** slot. Any remaining
  buffered span copies in order via 47869f7.
* **Partition.** 476e8a0 selects a pivot by pointer, inline or through
  4767760. Sampling writes no rows. The first pass compares row against
  pivot at 476eb1f and sends strictly smaller rows forward (476eb3c).
  The second form compares pivot against row at 476edaf and sends
  rows <= pivot forward (476edce). It handles an equivalent ancestor
  bound or an empty smaller side. The pivot itself is emitted at its
  scan position to the back at 476eba5 or front at 476ee3f. Thus equal
  rows always enter the same side, even across the skipped comparison.
  After i rows with f front choices, the next destinations are f and
  n−1−(i−f). The front copies straight via memcpy. The back reads from
  the scratch end downwards in pairs (476ec43/476ec6b and
  476eee3/476ef0b), then one if odd. XOR with 0xffffffffffffffe on
  even index j gives −2−j modulo 2^60 before scaling by 48. This
  restores encounter order on both sides. Recursion and tail iteration
  work on separate spans. Exhausting depth calls 47865b0 in eager mode
  at 476efb0, using the same run and merge rules.
* **Leaves.** Below 33, 476e8e4 calls 4769970. It seeds each half with
  one row or, from eight rows, four via 4768230. The latter orders two
  adjacent pairs by strict comparisons. For ordered pairs (l,h), (r,s),
  r < l selects the first output from the right and s < h selects the
  last from the left. The middle candidates at 476836b retain pair
  order if both come from one pair, otherwise left precedes right.
  Only a strictly smaller second candidate swaps them at 4768399.
  Insertions skip on nonnegative and shift further only on negative
  (4769afc/4769b86 and 4769c5a/4769ce9). The two-ended merge takes
  left on a front tie and right on a back tie (4769d80/4769dfa).
  4769e63 chooses the sole remainder for odd lengths.

Each transformation preserves encounter order within a key. Composition
therefore preserves it independently of the run schedule or pivot choice.

## Offline replay from repository root

~~~sh
make index fde-index
p=research/work-items/RE-012-node115-lock-report-collisions/large-sort
mkdir -p work/lock-large-sort
bash "$p/replay.sh" > work/lock-large-sort/tests.log
cmp "$p/offline.log" work/lock-large-sort/trace.log
cat work/lock-large-sort/tests.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
~~~

[trace.py](trace.py) requires Python 3.11+ with assertions enabled.
It decodes from indexed starts with GNU objdump -dw -Mintel, checks
readelf -Wr and reuses the pinned [RE-002 compiler templates](../../RE-002-node115-collections-monomorph-census/README.md).
All six bodies compare exactly after filling the recorded four-byte
PC-relative fields with observed destination minus field VA minus four.
No masks. Destinations were read from #115, so this checks consistency
with known Rust sort templates without independently predicting layout
or earning new byte credit. FDEs delimit the checks only. Six in-memory
sign condition changes fail byte equality.

[Independent Rust tests](ties.rs) model the local decisions using drain
indices as tags. [Real offline output](tests.log) includes all 256
four-row rank assignments, sizes 2–32 inside the large helper, both
merge directions and every pivot on mixed and all-equal fixtures.
For 21 rows the first two descend then the third rises, below the
11-row run minimum. One eager leaf retains indices 0,6,8,9,11,17,20
for a:b:7. Three deliberately corrupted models fail. Timings vary.

No captured execution, new implementation comparison, source edit or
gate change. This assumes valid rows, scratch and standard imported
memory operations. Allocation failure and unwind paths remain outside
the claim. Next determine which drain orders the upstream map can emit
for two distinct sites rendering the same name.
