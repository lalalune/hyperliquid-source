# RE-001 #11358 · Pending referrer rows before bulk append

Foundation / node runtime, Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base d2d0f45654bca03c1f38d91c25326e01a1408794. Static ELF VAs.

## Evidence

Change types: non-ui

Proof of change: The sibling growth replay supplied selected fields.
Here the caller builds the iterator, decoded intake supplies those fields
and append stores them. A separate in-order read checks every key and
value byte before redistribution. FDE headers and hashes are in trace.txt.

* At 23b5a9c..23b5ae5 length becomes an end pointer at base + 80*n.
  The object passed in RSI has head at +24 initialized to H+3 for
  H = 2^63. Its final four words are base, cursor, capacity and end.
  1cdeadf..1cdeb58 copies 112 bytes to rsp+240.
* H+3 means fetch from cursor. H+2 means stop. A current row from
  memory advances cursor by 80 before testing its head. Lookahead
  advances it again and stages a candidate. Exhaustion or H+2 there
  sets pending head H+2 and emits the current row once.
* At 1cdeca9..1cdecd8 equality combines 16 bytes with four zero-extended
  bytes. A mismatch retains lookahead in the pending slot. Equal keys
  with displaced heads H or H+1 loop at 1cdeb80 with the new head in
  RDX and cursor in RBX, bypassing reload from the stack. The last
  adjacent row wins. Other displaced heads enter separate cleanup.
* 1cdf1ad restores H+3 before passing rsp+320 to 282b7e0. Even an
  injected H+2 leaves cursor after the marker, before any suffix.

## Reproduce

Test results: Python 3.12.3 with assertions and Capstone 5.0.7 Intel.
From repository root with sibling storage and tree-growth readers run

~~~sh
p=research/work-items/RE-001-node115-snapshot-selection/i11358-referrer-tree-intake
python3 "$p/replay.py" | diff -u "$p/trace.txt" -
(cd "$p" && sha256sum -c MANIFEST.sha256)
~~~

Runtime logs: trace.txt records bytes, case number, input count, survivor
indices and consumed bytes. 29/29 ordinary cases including 20 single-byte
key differences and 65, 143, 144 and 145 distinct rows passed. Six
synthetic marker positions passed. Eight instruction mutations failed
assertions covering both markers, strides, equality, tail, pending store
and signed branch.

## Limits

Static transfers on synthetic opaque lanes, successful allocation, empty
initial leaf. Entry after vector preparation. Only distinct sorted rows
above 64 model the previously established CLI tree route. Duplicate and
marker tests probe internal branches without claiming valid CLI inputs.
No destructor calls on these equality cases, unwind, captured execution,
new compiled bytes, masks or gate. Attach to node115-btree-row-maps-1cde9f0.
Next check the suffix and capacity actually consumed at 282b7e0.
