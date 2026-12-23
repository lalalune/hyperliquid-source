# RE-001 #11358 · Equal referrer keys at run boundaries

Node runtime / fees / foundation, Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base ade837ee99309369d238aa575c118d940bc42a4f.

## Evidence

Change types: non-ui

Proof of change: i11358-referrer-storage left two different drift callees
unresolved. Both wrapper calls now lead to the same run and merge decisions.
ELF VAs with exclusive FDE ends in trace.txt, file offset VA minus 4096.

* At 0x4f9c82e the 20-byte memcmp compares next against current, stride
  80. JS selects descending. JS at 0x4f9c874 stops ascending on a decrease.
  JNS at 0x4f9c8e4 stops descending even on equality. The initial sign
  saved at rsp+24 inhibits reversal of a nondecreasing accepted run.
* 0x4f9cba6 checks scratch against min(left,right). The split pointer
  is base + 80*left. When left <= right, memcpy stages left. At
  0x4f9ccbb memcmp(right, staged left, 20) selects left for nonnegative
  EAX. SETNS advances scratch by 80, the sign bit advances right otherwise.
  When left > right, scratch holds right. At 0x4f9cc24 the comparison
  uses both last elements. Nonnegative selects right for the last free
  position and retreats scratch. Negative retreats left. The residual
  copy at 0x4f9ca41 uses the remaining scratch byte count.

## Implementation and comparison

The corresponding sites in the second body are +0x4120. Complete target
pair 1828/1857 raw bytes equal, 1813/1813 outside eleven RIP disp32
fields. Five memcmp and two memcpy slots agree. Four calls differ by
RELATIVE target 0x4e73cd0 versus 0x4e913b0. The log identifies all masks.
Under normal libc semantics, valid lengths and ordered input runs, both
directions preserve ties across the split. This matters because the
post-sort consumer keeps the last equal row. Internal run sorting remains
a separate obligation. No new Rust build, byte credit or gate. Annotate
existing node115-coll-w12-4f9c660 and node115-coll-w12-4fa0780.

## Reproduce

Test results: Python 3.12.3, Capstone 5.0.7 Intel, GNU readelf 2.42.
Runtime logs: trace.txt records static results for 12 selections and
all 80 byte offsets, two strict-tie mutations, descending condition
inversion and displaced final lane. No captured execution.

~~~sh
p=research/work-items/RE-001-node115-snapshot-selection/i11358-referrer-merge-order
python3 "$p/replay.py" | diff -u "$p/trace.txt" -
~~~

Next compare the two partition helpers including recursion and fallback.
