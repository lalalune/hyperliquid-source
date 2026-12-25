# RE-012 #11361 · Growing the settlement root before userRateLimit

Action dispatch, risk and info-api on Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source base c6e07862d1299fbc680c3e6fd850a694e7ae4468.

## Evidence

Change types: non-ui

Proof of change: [shift-http](../shift-http) stopped at eleven keys.
Here the arm 66 debit inserts key 43 into an already full touched set.
The payment to 70 inserts a thirteenth key. Both attempts and the final
query share the same synthetic exchange. Tree names are inferred.

Runtime logs: [growth.log](growth.log) records ELF VAs, visited bytes,
FDE bounds, import bindings, balances, route heads, target payloads and
Rust replies. Rows list root then children after growth. Transfer offsets
are relative to each node. Searches show key and node displacement from
the original leaf, collapsing consecutive probes of the same pair.

Test results: 16 attempts, 8/8 exact bodies. Starting at 45999 with 500
held leaves eleven keys and 90 used. At 51686 only the first succeeds,
giving surplus 1. At 51687 the second succeeds too, yielding surplus 92
for 70 and 18 for 43. Three separate byte mutations fail on copy source,
allocation size and child index. The first was initially expected to
fail later at key comparison.

## Reproduce

Run at repository root with Python 3.12.3, Capstone 5.0.7, GNU readelf
2.42, rustc and Cargo 1.95.0 and cached locked dependencies.

~~~sh
d=research/work-items/RE-012-i11361-user-rate-limit-fields/root-growth-http
python3 -B "$d/growth.py" | diff -u "$d/growth.log" -
(cd "$d" && sha256sum -c MANIFEST.sha256)
~~~

## Implementation and comparison

The call at 0x3709013 reaches 0x3506430..0x3506dca. For insertion
ranks 2, 5, 6 and 8, the branch at 0x35064d3 selects original separator
indices 4, 5, 5 and 6. The two middle cases place 43 on opposite sides.
After copying the upper suffix into a 232-byte leaf, 0x3506a23 requests
328 bytes for a root. Child pointers at +232 and +240 correspond to
backlink indices at child+228. Repeat payments probe both levels without
another allocation. The existing split-http release info-api writer and
optimized hl-node user_rate_limit.rs probe supply unmasked Rust bodies.
Reader trace in [dense-http](../dense-http/reply.log).

## Results and limitations

Static interpretation only. Allocation returns synthetic addresses,
memory primitives are modeled and split-http clock, Once and drop
assumptions remain. No synchronized state, captured execution, new
compiled window, registration or gate. Next trace an existing parent's
edge shift when a non-root child splits.
