# RE-012 #11361 · From usage row through the ready userRateLimit projection

Info-api / fees / hl-node, Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source and reference base `f00aaa6bfb03b4c52d03ea4b3193ee0ce6fe956c`.
Static observation with synthetic state and an independent Rust comparison.

## Reproduce

From repository root on Linux x86-64 with Python 3.12.3, Capstone 5.0.7
and rustc 1.95.0, using only the standard library for the Rust probe

```sh
d=research/work-items/RE-012-i11361-user-rate-limit-fields/ready-volume
python3 -B "$d/compare.py" | diff -u "$d/compare.log" -
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

## Evidence

Change types: non-ui

Test results: [compare.log](compare.log) records 28/28 identical 32-byte
payloads, the ordered first path, visited instructions with original hex
inside eight checked ELF VA FDEs, RELATIVE slots and vector constants.
All four in-memory mutations fail, changing the surplus load, division,
volume store or guard decrement. No captured executable was run.

Proof of change: [future-roundtrip](../future-roundtrip) supplied a
closure result and [budget-row-readback](../budget-row-readback) stopped
before float conversion. This replay joins them from 0x2976385 up to
0x2975c1f exclusive. At 0x2a3c067 the state +0xb00 pointer reaches
0x2b91990 with the guard at +0x6a8 holding 16. The guard returns to zero.
At 0x2a3c07f the low and high u32 halves interleave with exponent words.
Subtracting the two biases and summing produces binary64 before division
by 100.0. Stores at 0x2a3c465/473/480 carry this value and three integer
words through to output tag 24 and payload +8.

Runtime logs: compare.log includes the mixed DEX case (98 + 1 + missing
+ 2), a singleton miss and transitions around 2^32, 2^53 and 2^63 through
u64::MAX. The logged hex is little endian in reply argument order.

## Implementation and comparison

[compare.py](compare.py) compiles the unchanged arithmetic span from
src/hl-node/src/user_rate_limit.rs with an argument recorder replacing
reply. The input total uses the fixture sum. Both release-like optimization
and overflow checks are enabled. No masks, compiled code identity, new
registry windows or gates claimed.

## Results and limitations

tools/x86_115.py stops at 32-bit CVTSI2SD. Local byte-checked steps
cover that operation, UNPCKLPS and uncontended LOCK XADD. Synthetic
clock and elapsed results, allocation, cleanup and release callbacks,
initialized defaults and the fold and DEX hooks in the sibling packet
exclude scheduling, contention, lazy initialization and real synchronized
state provenance. Tag interpretation beyond this path remains open.
Next compare serialized JSON for these projected values.
