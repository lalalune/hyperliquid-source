# RE-001 #11358 · Do ties survive insertion and the last odd row?

Node runtime / fees / foundation, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base b8afcd7ea49abccb74147479bf1540bc8958a53f.

## Evidence

Change types: non-ui

Proof of change: i11358-referrer-four-row stopped at the two sorted
seeds. The remaining normal path preserves the order of tied 20-byte
keys through both insertions and the merge. Thus within this helper
an earlier equal row cannot replace the last duplicate on the way to
the adjacent-run winner pass. This says nothing about initial map order.

Runtime logs: trace.txt continues at ELF VA 0x53f13cd through exclusive
FDE end 0x53f199b. Text offset is VA minus 4096, rodata offset equals
VA and data.rel.ro offset is VA minus 8192. Observations follow.

* At lengths 2..7 the two seeds are single copies. Otherwise each
  starts with four rows. At 0x53f150e and 0x53f16b7 JNS skips shifting
  on equality. At 0x53f15a7 and 0x53f1769 JS continues shifting only
  for a strictly smaller incoming key. The saved row at RSP+64 fills
  the hole. The right loop uses a moving base plus a fixed index.
* Both merge calls compare right against left. For equal heads CMOVNS
  at 0x53f17e2 selects left and SETNS advances left. For equal tails
  CMOVNS at 0x53f1853 selects right and SETNS retreats right. Each
  iteration writes both ends. After floor(n/2) iterations 0x53f1905
  takes the remaining odd row from left iff its front is below its
  exclusive end. Both front/end pairs must then coincide.
* Mismatch reaches 0x53f196b via either cursor test. The trace binds
  three RELATIVE edges to 0x1686060, 0x1680e80 and 0x5c826c0.
  The first wrapper supplies 0x478e58 and 0x99. Interpreting the
  latter as a tagged length (shift right one) yields the 76-byte
  total-order diagnostic. Its location at 0x6407ee8 resolves to
  smallsort.rs line 860 column 5. The cleanup block at 0x53f1973
  passes n*80 to memcpy then calls the unwind stub. Landing-pad
  selection and behavior after the last wrapper remain unverified.

## Reproduce

From repository root on Linux x86-64, Python 3.12.3, Capstone 5.0.7
Intel, GNU readelf 2.42. Uses sibling packet readers.

~~~sh
p=research/work-items/RE-001-node115-snapshot-selection/i11358-referrer-small-finish
python3 "$p/../i11358-referrer-four-row/replay.py" | diff -u "$p/../i11358-referrer-four-row/trace.txt" -
python3 "$p/replay.py" | diff -u "$p/trace.txt" -
~~~

## Implementation and comparison

Test results: checked all six remaining comparator call sites and
13 copy blocks with five decoded lane pairs each. Base registers
are supplied separately per block. The ordering model uses decoded
branch and select conditions with inferred cursor arithmetic, valid
scratch, stable seeds and memcmp signs. Stable index order and both
cursor checks passed all 2044 binary inputs of lengths 2..10 and
186 directed cases (six per length 2..32, repeats included). Forced
inconsistent tail signs leave both cursor pairs unequal. Seven byte
mutations rejected, including width, shifts, row store and odd select.

## Results and limitations

No captured execution, new Rust build, normalization or gate. Attach
the comparator and failure edges to the existing Rust core window
node115-rust-vendor-w7-rust-core-53f0fd0 without additional byte credit.
The next question is whether run detection and reversal in the two
outer drift routines can reverse equal keys before merging.
