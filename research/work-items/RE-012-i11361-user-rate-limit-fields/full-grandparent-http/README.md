# RE-012 #11361 · Two internal splits during userRateLimit settlement

Linux x86-64 node #115, action-dispatch, risk and info-api.
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source and packet base 5405c6ae505deb1b930082bbc3cfdb00dcc35fac.

## Evidence

Change types: non-ui

Proof of change: [grandparent-http](../grandparent-http) stopped at
one separator. Fill the upper node with 11 separators, each followed
by a 35-key subtree. The debit now propagates twice and raises the
height from two to three. The recipient still reaches the original
credit leaf through the new root and the inserted edge under 60.

Runtime logs: [raise.log](raise.log) includes ELF VA bytes on visited
paths, readelf FDEs and relocations, allocation sizes, copy triples
(source, destination relative to debit leaf, byte count), comparisons,
balances, wire payloads and JSON. [raise.py](raise.py) checks every
active key, edge and child backlink including the 385 cold keys.

At 0x3709013 in [0x3708fc0,0x37090d5) the call to
[0x3506430,0x3506dca) takes the full path at 0x35066cc twice.
The edge-zero case selects index four at 0x35066e6. Six keys
and seven edges move to the new sibling. Unlike the lower split,
the retained side needs room at its front. Calls at 0x35068c9
and 0x3506903 shift 80 and 32 bytes, with the four-way ordinal
repair through 0x35069ea. The new root contains 334 above
[60,190,226,262,298] and [370,406,442,478,514,550].
The store at 0x3506a6f publishes height three. At 0x3709018
the two successive insert returns precede the count increments.

## Reproduce

From repository root with Python 3.12.3, Capstone 5.0.7, GNU
readelf 2.42, Cargo and rustc 1.95.0. The cross-root-http replay
builds the locked offline release info-api and optimized Rust probe.

~~~sh
d=research/work-items/RE-012-i11361-user-rate-limit-fields/full-grandparent-http
python3 -B "$d/raise.py" | diff -u "$d/raise.log" -
(cd "$d" && sha256sum -c MANIFEST.sha256)
~~~

## Implementation and comparison

Test results: both prior cross-root-http and grandparent-http logs
reproduced exactly. Here 8/8 JSON bodies match the Rust reader and
projection across 16 attempts. Cash 45999 with 500 held leaves
479 keys unchanged. Both 51686 and 51687 end at 481 keys with
surplus 1 and 92 for 70. Three instruction mutations fail on
upper shift width, fourth ordinal repair and height respectively.

## Results and limitations

Synthetic sorted keys and static interpretation only. Tree roles
are inferred. Allocation, copy, comparison, clock, Once and drop
remain modeled. No synchronized input, captured execution, compiled
comparison, masks, registry or gate change. Next distinguish a
promotion that inserts on the new sibling side of the split.
