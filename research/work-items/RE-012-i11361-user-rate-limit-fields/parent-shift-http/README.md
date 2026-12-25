# RE-012 #11361 · Settlement through a relocated child

Linux x86-64 node #115, action dispatch, risk and info-api.
Target a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source base 00e7151a15011cdddd0e09263c05f67abbb8c781.

## Evidence

Change types: non-ui

Proof of change: [root-growth-http](../root-growth-http) allocated
a new root. This case begins at height one with 41 keys. The first
debit inserts 43 into a full leftmost leaf and promotes 7 into the
existing root. The next credit inserts 70 through a displaced pointer.
The same memory supplies the second attempt and userRateLimit query.

Runtime logs: [parent.log](parent.log) includes ELF VA instructions,
FDEs, slot bindings, ordered key rows, transfers as source offset,
destination offset and byte count relative to the original leaf,
search routes, balances, target payloads and unmasked Rust JSON.

Test results: 8/8 bodies over 16 attempts. At 45999 with 500 held
the tree stays unchanged and 70 has 90 used. At 51686 and 51687 the
tree grows exactly once to 43 keys, despite different success counts.
Surplus for 70 changes from 1 to 92. Querying 43 after two purchases
returns 18. Three byte changes independently break pointer copy
length, destination stride and the final unrolled child index store.

## Reproduce

From repository root with Python 3.12.3, Capstone 5.0.7, GNU readelf
2.42 and Cargo/rustc 1.95.0 with cached offline locked dependencies.

~~~sh
d=research/work-items/RE-012-i11361-user-rate-limit-fields/parent-shift-http
python3 -B "$d/parent.py" | diff -u "$d/parent.log" -
(cd "$d" && sha256sum -c MANIFEST.sha256)
~~~

## Implementation and comparison

The 0x3709013 call into 0x3506430..0x3506dca takes the non-null
parent path past 0x350666c. Only a 232-byte leaf is allocated.
0x3506b2c moves five 20-byte separators. 0x3506b60 shifts five pointers
from root+240 to root+248. The inserted pointer at root+240 leads to
43. Key 70 goes to the old first right sibling now at index two.
0x3506bdb and 0x3506c0b through 0x3506c4a repair child+228 in scalar
and four-way groups. Names are inferred from offsets and use.
Existing optimized hl-node user_rate_limit.rs and release info-api
probes supply Rust bodies. See [dense-http](../dense-http/reply.log)
for reader bytes.

## Results and limitations

Static interpretation with synthetic allocation and modeled memory
primitives, clock, Once and drop as in root-growth-http. No captured
execution, synchronization, new compiled window, registration or gate.
Next test propagation from a full child into an eleven-key parent.
