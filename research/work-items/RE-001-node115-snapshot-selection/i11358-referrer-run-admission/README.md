# RE-001 #11358 · Referrer run admission and whole-row reversal

Node runtime, fees and foundation. Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference a71661d58b92b5ee3a7a5f264a04cfd7a6f574e1.

## Evidence

Change types: non-ui

Proof of change: i11358-referrer-merge-order established strict decrease.
This pins when the scanner actually changes row order and which count
it reports after rejecting a prefix. ELF VAs, exclusive ends, text file
offset VA minus 4096. The second drift body uses the same offsets +0x4120.

* Calls at 0x4f4099e and 0x4f39cce set R8B iff n < 65. In the wrapper
  domain n >= 21, 0x4f9c6b1..0x4f9c701 sets the minimum at rsp+40 to
  min(64,ceil(n/2)) through 4096. Above that, k is ceil(floor(log2(n))/2)
  and the minimum is floor((floor(n/2^k)+2^k)/2). It first exceeds
  64 at 4224.
* A short remainder skips scanning. A rejected prefix restores the
  entire remaining count from RBP at 0x4f9c8ff. With R8B originally
  set, 0x4f9c7ef sorts min(32,remaining) and reports twice that plus
  one. Otherwise 0x4f9c890 reports twice min(minimum,remaining).
  At 64 rows a failed first scan gives 65. At 65 it gives 66.
* On acceptance the saved initial sign gates reversal. The loop at
  0x4f9c950 exchanges five lane pairs per iteration from opposite
  ends, leaving the middle intact. Equality breaks a decreasing run
  before the equal successor, so reversing cannot exchange ties.
  0x4f9c9a9 emits twice the accepted length plus one.

## Reproduce

From repository root with Python 3.12.3, Capstone 5.0.7 Intel and GNU
readelf 2.42. Requires sibling storage and merge-order readers.

~~~sh
p=research/work-items/RE-001-node115-snapshot-selection/i11358-referrer-run-admission
python3 "$p/replay.py" | diff -u "$p/trace.txt" -
~~~

## Implementation and comparison

Runtime logs: trace.txt includes both FDE pairs, calls, raw instructions,
all eleven RIP disp32 exclusions for the target pair and mutation outcomes.
Test results: 16 minimum cases, eight descriptors and six byte provenance
cases including guards passed. Five corruptions rejected. Static model
uses inferred register roles and decoded arithmetic and lane operands.
The two-row loop case exercises an internal edge outside wrapper reach.

## Results and limitations

No captured execution or new Rust match. Exploratory rustc 1.95.0 -O
library probes with a 20-byte key and 60-byte payload (tuple or C layout
aligned to eight) produced 1888-byte drift bodies versus 1857 here.
No source identity inferred. Annotate existing node115-coll-w12-4f9c660
and node115-coll-w12-4fa0780 only. No gate requested. Next resolve when
even descriptors combine without sorting and how scratch bounds affect it.
