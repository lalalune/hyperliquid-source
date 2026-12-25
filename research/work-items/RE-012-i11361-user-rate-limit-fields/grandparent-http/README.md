# RE-012 #11361 · Stop split propagation at an existing grandparent

Linux x86-64 #115 action-dispatch, risk and info-api.
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 426929931de58989f36307b058c665458110dafe.

## Evidence

Change types: non-ui

Proof of change: [cross-root-http](../cross-root-http) needed a
second 328-byte allocation to raise the root. With a 119-key tree
and one free-standing sibling subtree, the same settlement carries
60 up one more existing edge. The original root pointer and height
two survive. The original right subtree moves from slot 1 to 2.

Runtime logs: [stop.log](stop.log) contains readelf FDEs, relocations,
visited ELF VA instructions, comparison slots, node rows, copy triples
(source, destination and byte length relative to the debit leaf),
payment balances and raw Rust JSON. [stop.py](stop.py) checks the
35 keys in the displaced subtree including all six leaves.

At 0x3709013 in [0x3708fc0,0x37090d5) the call into
[0x3506430,0x3506dca) first splits the leaf and full internal
node. The parent length comparison against 11 at 0x35066cc permits
the 0x3506ae5 path for the grandparent. The calls at 0x3506b2c
and 0x3506b60 shift separator 190 by 20 bytes and the final edge
by eight. The ordinal store at 0x3506bdb repairs the displaced
edge. On return to 0x3709018 the root is [60,190]. The recipient
lookup now descends the middle edge. Its promotion of 67 stays
below the root. Only allocations of 232, 328 and 232 bytes occur.

## Reproduce

From repo root, Python 3.12.3, Capstone 5.0.7, GNU readelf 2.42,
rustc and Cargo 1.95.0 with locked offline release dependencies.

~~~sh
d=research/work-items/RE-012-i11361-user-rate-limit-fields/grandparent-http
python3 -B "$d/stop.py" | diff -u "$d/stop.log" -
(cd "$d" && sha256sum -c MANIFEST.sha256)
~~~

## Implementation and comparison

Test results: 8/8 exact Rust bodies over 16 attempts using the same
optimized hl-node reader and info-api projection as cross-root-http.
Refusal at 45999 with 500 held preserves 119 keys. Both 51686 and
51687 finish with 121 despite different second attempt outcomes.
Surplus for 70 is 1 and 92 respectively. Mutations independently
break the upper pointer copy length, a child ordinal and a full leaf key.

## Results and limitations

Synthetic state and static instruction interpretation. Inferred
tree roles, modeled allocator, copy, comparison, clock, Once and drop.
No captured run, synchronization, compiled window, masks, registry
or gate change. Next examine a full grandparent where the second
internal split must propagate again.
