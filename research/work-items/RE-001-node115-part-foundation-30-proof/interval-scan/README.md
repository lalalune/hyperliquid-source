# RE-001 #3906 Foundation wake flag and interval scans

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base d640d49a6c1a1a20faf206d21637dff4da4decbc had paired queries and
wait planning but no scan. src/node115-billion-remainder/lib.rs now
projects raw selection and callback order over caller-supplied slots.

## Evidence

offline.log records ELF VAs, hashes and FDE headers relative to the CIE at
0xca6ed8. Within [0x6367e60,0x6368e3f), 0x6367fb9 and 0x63685fe call
0x634eba0 to load the dword at 0x65096b0. The first entry compares the
saved start against that count. The second tests only for zero count.
Both use rbp-0x190 as start, index qwords at 0x65096c0 and reload the
dword stride at 0x6711aa8. Empty paths enter untimed waits as recorded
in the parent and stored-wake packets. The first flag pointer comes
from rbp-0x198 (see stored-wake), the second load directly uses +0xac.

Nonzero goes through 0x6368000 or 0x6368648. Zero selects 0x6368280 or
0x63689d8 and visits each non-null pointer via 0x6361170. Each loop
checks unsigned best <= 100000000 before querying 0x63c0450 with
pointer +0x2998. This check follows the visit. CMOVA retains the unsigned
minimum. Thus [100000000, null, 1] keeps 100000000 even though the final
pointer is loaded and, for flag zero, visited. Trace letters L, V and Q
mean load, visit and query. Names are inferred from use.

## Reproduce

From repository root with Python 3.12.3, Capstone 5.0.7, pyelftools 0.32
and Linux x86-64 rustc 1.95.0, run the following. The sibling script
uses offline locked Cargo and rustc -O edition 2021. Only local Rust runs.
tests.log retains the revision source digest and omits checkout prefixes.

```sh
d=research/work-items/RE-001-node115-part-foundation-30-proof
bash "$d/interval-pair/check.sh" interval-scan
(cd "$d/interval-scan" && sha256sum -c MANIFEST.sha256)
```

## Implementation and comparison

replay.py reads both paths from decoded operands with synthetic memory,
start zero and stable strides 1 and 3. The two sites and both strides
agreed for 1755/1755 Rust cases including empty input, unsigned extremes
and equality at the floor. Empty paths are represented by all ones.
Two flag and four threshold branch mutations caused trace mismatches.
Eleven Rust tests, ten Python tests, formatting, Clippy and four earlier
replays passed. The initial example printer referenced a missing 1 ns
fixture. The retained run includes it in the full product.

Assume stable traversal, ordinary returns and supplied query words.
No native table construction, concurrency semantics, helper side effects,
compiled byte comparison, normalization, two-build result, relocation
closure, registration or gate claimed. Next inspect what 0x6361170
changes before the query and which of its callbacks are conditional.
