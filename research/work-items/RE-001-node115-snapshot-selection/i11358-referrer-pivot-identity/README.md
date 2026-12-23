# RE-001 #11358 · Which referrer row becomes the partition ancestor?

Node runtime / fees / foundation. Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 7820b8d7f06de971a22e708c2eddc45f1ae718e7.

## Evidence

Change types: non-ui

Proof of change: the partition replay supplied the pivot index. The linked
helper established its body but excluded the caller. This packet derives
the index and ancestor bytes for both call paths. Addresses are ELF VAs
(text file offset VA minus 4096). trace.txt includes three FDE headers,
exclusive ranges, body digests and selected instructions.

* At 0x4e73d53 and its counterpart +0x1d6e0, let n be the current
  partition length, q = floor(n/8). The caller forms byte offsets 0,
  320q and 560q. With positive depth, lengths 33 through 63 use the
  inline comparison. From 64 the call passes these pointers and q.
  At 0x4e66014 width 8 starts another level under each pointer.
* For ordered candidate positions A,B,C, the two sign bits A<B and
  A<C differing select A. Otherwise B<C differing from A<B selects C,
  else B. This is median by key with ties resolved by descending
  original position **within each triple**. Children occupy disjoint
  ordered intervals. It is not a global median of all sampled rows.
  With all keys equal, repeated middle selection gives zero-based
  indices 28, 36, 280 and 292 for n = 63, 64, 511 and 512.
* At 0x4e73de5 the pointer difference 80i shifts right four to 5i.
  The low 64 bits after multiplying by 0xcccccccccccccccd give i.
  This assumes a valid nonwrapping slice. Stack +0x30 receives i,
  +0x58 the pointer. Five vector transfers preserve every byte at
  +0x70 through +0xbf. R9 points there at 0x4e7411e before the
  recursive call via 0x64eb3d0 (second body via 0x64eb600).
  This supplies the ancestor on that edge even if partitioning has
  since overwritten the original row. Assumes valid separate scratch,
  ABI-preserving callees and no indirect alias of the local copy.

## Reproduce

Test results: Python 3.12.3, Capstone 5.0.7 Intel, GNU readelf 2.42.
Run from repository root with assertions enabled.

~~~sh
p=research/work-items/RE-001-node115-snapshot-selection/i11358-referrer-pivot-identity
python3 "$p/replay.py" | diff -u "$p/trace.txt" -
~~~

Runtime logs: trace.txt. Each summary gives caller, n, leaf count,
case count, all-equal index and SHA-256 of selected little-endian u16
indices in generation order. Static analysis only.

## Implementation and comparison

The replay checks decoded selectors and sampling constants, models
memcmp signs, tracks vector byte offsets, checks explicit intervening
RSP stores and resolves both recursive slots. The oracle sorts triples
by (key, negative index) on the same tree. For each caller all ternary
leaf assignments at 33, 63, 64, 71, 511 plus 32 patterns each at 512,
4095 and 4096 passed (59,199 per caller). Six mutations rejected across
conditional move, branch, division, copy offset, stride and threshold.

## Results and limitations

These are static cases under supplied entry conditions, not executions
or an exhaustive sort proof. No new Rust body, comparison masks or
extent. Annotate node115-rsc-4e73cd0 and node115-rsc-4e913b0 alongside
the pivot-link packet. No gate. Next trace the right partition's
ancestor reset and depth update through the loop backedges.
