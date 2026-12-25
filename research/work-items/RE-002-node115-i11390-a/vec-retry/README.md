# RE-002 #11390 · Vec append after Cursor exhaustion

Foundation, rust-std and alloc. Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 5405c6ae505deb1b930082bbc3cfdb00dcc35fac. All addresses are ELF VAs.

## Evidence

Change types: non-ui

Test results: From repository root on Linux x86-64 with Python 3.12.3,
pyelftools 0.33, Capstone 5.0.7, GNU ar 2.42 and rustc 1.95.0
(59807616e, LLVM 22.1.2). Two offline runs agree.

    set -eo pipefail
    d=research/work-items/RE-002-node115-i11390-a/vec-retry
    mkdir -p work
    python3 -B "$d/compare.py" | cmp - "$d/offline.log"
    (cd "$d" && sha256sum -c MANIFEST.sha256)

Runtime logs: offline.log replays cursor-string transitively. TEXT and THIN
give raw count, length, target hash, source and placed bytes. CASE gives
capacity, used, requested, formatted flag, observed length and capacity.
Only the new synthetic Rust probe runs (rustc --edition=2021 -O in work/).
Baseline make verify reported packet digest mismatch tools/gas_auction_price.py.
make catalogue-check reported stale research/catalogue/components.json.

Proof of change: Prior Cursor bounds stopped at the +72 retry. For table
0x64c38d8 this enters 0x5caca20, selects 0x64c2e30 at 0x5caca41 and
calls core formatting through 0x64df6f0. Each write_str dereferences the
adapter at 0x5ca5b3e. Direct +56 instead takes the Vec itself. From +24
both methods have identical bytes except the two call displacements.

## Implementation and comparison

| Complete FDE start | Source | Raw | Placed |
|---|---|---:|---:|
| 0x5ca8b10 | libstd 2237 | 101 | 108 |
| 0x5ca5b30 | libstd 1716 | 101 | 108 |
| 0x5c7f850 | libstd 420 | 122 | 130 |
| 0x5c8b9f0 | thinlto_sv1 std | 194 | 206 |

Use MIT OR Apache-2.0 published sysroot sections and the retained
RE-002-node115-thinlto-std-vendor-census Rust object bytes with
RE-002-node115-rawvec-layout-link bindings. Section 1000 fails by
extent (175 vs 206). Apply S-4-P at all eleven fields, no masks.
Check all four dynamic allocator destinations and flip each placed code
byte separately. The two caller layouts cannot substitute for one another.

The unsigned JA at 0x5ca5b4e reserves iff request exceeds capacity
minus length. Zero skips memcpy. Growth takes max(length + request,
2 * capacity, 8) for byte layout (ECX and R8D both one). Successful
growth uses malloc for empty capacity or realloc otherwise. Alignment
one cannot exceed the positive requested size, excluding both extended
allocator edges. After reserve the adapter reloads length and pointer,
copies at pointer + old length and publishes the new length at +16.
This describes one append, independent of previous partial Cursor bytes.

## Results and limitations

518/552 raw, 552/552 placed across four existing windows. No duplicate
registration or gate requested. The target-derived branch projection
agrees with the probe on 294 calls (222 distinct inputs including mode).
Prefix and payload bytes passed. Exact-only reserve and a floor of four
disagree on the recorded small cases. Single-string formatting tests
observable results only. The local compiler can optimize the dispatch.
No captured execution, allocator internals, whole panic reconstruction
or original build identity claimed. Next distinguish overflow from
allocation failure at the common error destination.
