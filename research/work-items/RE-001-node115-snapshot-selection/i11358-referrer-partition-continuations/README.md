# RE-001 #11358 · Which referrer slice retains the lower bound?

Node runtime / fees / foundation, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base cd02edb0c5c12fec352006e3871865e18e697813.

## Evidence

Change types: non-ui

Proof of change: sibling partition-order and pivot-identity established
stable groups and a saved pivot. This joins their outputs to the next
sort inputs on both compute-referrer-states paths. Linked ELF VAs below
use the first body. Add 0x1d6e0 for the second. Text offsets subtract
4096. See trace.txt for FDE headers and exclusive ends.

* Entry checks length before budget. 0x4e73d49 saves the budget and
  0x4e73de1 decrements it once even when two splits are required.
* For strict count k > 0 the call at 0x4e74123 (RELATIVE slot
  0x64eb3d0, second 0x64eb600) recurses into its own body on
  [k,n) with R9 pointing at the copied pivot at rsp+112. The
  prefix [0,k) continues with its incoming ancestor at rsp+72.
  Both sides use the same reduced budget and scratch pair.
* A nonnegative ancestor comparison or empty strict prefix takes
  0x4e74140. For inclusive count k the code skips the prefix,
  advances 80*k bytes and clears the ancestor before looping.
  At k=n the separate 0x4e74426 path passes the end and length
  zero directly to 0x53f0fd0. In either continuation lengths below
  33 go to that small sort. Otherwise zero budget calls 0x4f9c660
  or 0x4fa0780 with R8D=1.

## Reproduce

Repository root, Python 3.12.3 with assertions, Capstone 5.0.7 Intel
and GNU readelf 2.42. Uses sibling merge-order and storage readers.

~~~sh
p=research/work-items/RE-001-node115-snapshot-selection/i11358-referrer-partition-continuations
python3 "$p/replay.py" | diff -u "$p/trace.txt" -
~~~

## Implementation and comparison

Runtime logs: trace.txt includes selected instruction bytes, sample
call tuples, counts by exit and four rejected in-memory changes.
Test results: per body 11 direct exits and 2892 continuation cases
passed, including all nonempty group sizes for n=33,64,97 and budgets
1,2,12. Mutating decrement to increment initially hit an unsupported
opcode. Both are now evaluated and the changed budget fails comparison.
Other controls change threshold, stride and reset.

## Results and limitations

Scalar transfer uses synthetic pointers, nonwrapping sizes, sufficient
scratch, normal SysV returns and comparison signs. It supplies pivot
and partition summaries, skips row moves and checks direct stack writes
and selected live registers across copy loops. It stops at the next
pivot, small sort or fallback. No captured execution, end-to-end sort,
Rust comparison, masks, new window or gate. Annotate node115-rsc-4e73cd0
and node115-rsc-4e913b0 only. Next resolve the writer error object's
indirect call after serialization.
