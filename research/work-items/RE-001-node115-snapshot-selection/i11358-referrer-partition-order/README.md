# RE-001 #11358 · Does reverse scratch storage reorder referrer ties?

Linux x86-64 node #115, node runtime / fees / foundation.
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference fb3859431d50b97128c6a1fabddff1467e602216.

## Evidence

Change types: non-ui

Proof of change: i11358-referrer-merge-order left four calls per drift
body unresolved beyond the entry address. Both callees preserve order
within each partition despite building the suffix backwards. ELF VAs,
exclusive FDE ends and hashes in trace.txt. Text file offset is VA - 4096.

* 0x4e73e56 tests a supplied ancestor against the pivot when present.
  A nonnegative result enters 0x4e74140, as does zero strict prefix
  at 0x4e740ec. Otherwise the ordinary split at 0x4e73ece compares
  row against pivot for 20 bytes. CMOVS sends strictly smaller rows
  to the prefix. The pivot itself goes to the suffix at 0x4e73f40.
* The second split reverses operands at 0x4e741a0. CMOVNS and SETNS
  put rows <= pivot in front, including the pivot via 0x4e7420a.
  Under the inherited lower bound this separates equal rows. The
  remaining suffix continues with ancestor cleared at 0x4e743dd.
* For row j and prior prefix count c, destination indices are c or
  n-1-j+c. Thus each suffix write descends by one suffix slot.
  After prefix memcpy the paired loop reads scratch from the end.
  For even t, multiplying (t XOR 0xffffffffffffffe) by 80 modulo
  2^64 gives -80*(t+2). The other load starts at -80*(t+1).
  The odd tail uses ~t. Each suffix row therefore returns in input
  order. This includes equal keys on either side of the pivot index.

## Implementation and comparison

Complete target pair 0x4e73cd0 and 0x4e913b0, 1889/1937 raw bytes
equal and 1873/1873 outside 16 four-byte fields. Trace lists offsets
for 12 calls, one load and three LEAs. Two additional register calls
use the same R14 memcmp load. All 14 call sites per body resolve.
Only the recursive slot and depth fallback differ in destination.
Each slot calls its own body. At depth zero each returns to its
corresponding drift sort with R8D=1. Both use 0x53f0fd0 below 33
at entry and share pivot helper 0x4e66000. Error data addresses
agree, including both source location records. For LEA the first
address pair is the reference, the last pair shows available
RELATIVE addends or the same address. No error execution inferred.

## Reproduce

Test results: Python 3.12.3, Capstone 5.0.7 Intel, GNU readelf 2.42.
Runtime logs: trace.txt records the complete comparison, selected
instruction bytes, 60 partitions and four rejected mutations.

~~~sh
p=research/work-items/RE-001-node115-snapshot-selection/i11358-referrer-partition-order
python3 "$p/replay.py" | diff -u "$p/trace.txt" -
~~~

Static transfer analysis supplies valid scratch, scalar index formulas,
pivot position and comparison signs. It propagates byte labels through
decoded MOVUPS operands and compares all output offsets with a stable
two-group oracle. Cases exercise each split independently, including
synthetic inputs outside the ancestor invariant. No captured execution,
Rust build, whole-sort proof or gate. Annotate node115-rsc-4e73cd0
and node115-rsc-4e913b0 with recursive and drift edges, no new bytes.
Next verify the shared small-sort tie handling at 0x53f0fd0.
