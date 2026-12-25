# RE-001 #11358 · When do deferred referrer runs become sorted?

Node runtime, fees and foundation. Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 5c247384491ac62d69a9e17f67aea2e3db44ff67.

## Evidence

Change types: non-ui

Proof of change: i11358-referrer-run-admission left the descriptor
consumer open. This connects both drift wrappers and both depth-zero
reentries to the decision to concatenate, order one or both sides,
or order the entire vector at exit. ELF VAs, exclusive FDE ends,
text file offsets VA minus 4096. Second drift body at +0x4120.

* At 0x4f40900..0x4f40959 scratch capacity in rows is
  max(51,min(n,100000),ceil(n/2)). Up to 51 rows use the stack,
  otherwise the wrapper requests 80 times the selected count.
* For consecutive spans [a,b), [b,c), 0x4f9c69e and 0x4f9c9b6
  give scale ceil(2^62/n) and the leading common bit count of
  (a+b)*scale and (b+c)*scale. At 0x4f9cd35 depth and descriptor
  go in parallel arrays. The byte read at rsp+rdi+0xa5 precedes
  the next write index by one. JB at 0x4f9ca7f stops popping when
  the stored depth is smaller. End of input supplies depth zero.
  The model omits the initial zero-length sentinel.
* 0x4f9caa3 and 0x4f9caad permit an even combined descriptor only
  if both are even and their sum in rows fits scratch. Otherwise
  each even side is sorted at 0x4f9cb0f or 0x4f9cb81 before merging.
  The smaller side always fits because scratch covers half the
  entire input. The merged descriptor is odd at 0x4f9ca5e.
  At 0x4f9cd53 an odd result returns directly. Even invokes
  0x4f9cd89. All three budgets are twice floor(log2(side length)),
  using total length at exit. The separate 0x4f9c7ef eager call
  supplies zero budget for at most 32 rows.
* Even above 64, fallback calls at 0x4e7440f and 0x4e91aef force
  eager mode. Failed scans then create sorted chunks only, so no
  deferred call reenters the same full-length quicksort.

## Reproduce

At repository root with Python 3.12.3, Capstone 5.0.7 Intel and GNU
readelf 2.42. Requires the sibling merge-order and storage readers.

~~~sh
p=research/work-items/RE-001-node115-snapshot-selection/i11358-referrer-drift-schedule
python3 "$p/replay.py" | diff -u "$p/trace.txt" -
~~~

## Implementation and comparison

Runtime logs: trace.txt records six FDEs, raw instructions, eight
resolved partition edges and the eleven RIP disp32 masks used solely
in comparing the two drift bodies. No captured execution or Rust build.

Test results: 30 schedules across 15 lengths. Uniform assumes every
scan fails, leading accepts the first minimum-sized run only, fallback
uses forced eager with failed scans and sufficient scratch. The log
lists deferred calls only, with side, length and budget. For uniform
100000 rows, 309 concatenations precede one final call with budget 32.
At 100001, 308 precede calls for 50065 and 49936 with budget 30 each
and one merge. For 4097 fallback rows all 128 joins merge directly.

## Results and limitations

A top-down split using endpoint bisection agrees with the stack on
every join in these cases. The original tree check missed clearing
the sorted flag mask. Checking accepted plus deferred row totals
now catches that change. Five mutations rejected. Static transfer
uses inferred register roles, nonwrapping valid sizes, synthetic run
lengths and normal returns. No claim about actual user inputs,
allocation failure, complete sorting or a full gate. Annotate existing
node115-coll-w12-4f9c660 and node115-coll-w12-4fa0780 and their
node115-rsc-4e73cd0 and node115-rsc-4e913b0 edges without new bytes.
Next resolve pivot sampling at 0x4e66000 and how it preserves row
identity on equal comparisons.
