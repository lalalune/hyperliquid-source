# RE-004 #3908 · Compiled first-tier notional cap

Assets, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 08af4b48ec8b54e33bba386508657179fec8f7fd. MIT, independent Rust.
ELF VAs, end exclusive. Static analysis and synthetic Rust execution only.

## Reproduce

From checkout root with work/ present, Python 3.12, Capstone, GNU binutils
2.42 and rustc 1.95.0

```sh
D=research/work-items/RE-004-i3908-spot-meta-and-px-diff/tier-native
python3 -B "$D/prove.py" >work/tier.log
cmp work/tier.log "$D/offline.log"
(cd "$D" && sha256sum -c MANIFEST.sha256)
```

## Evidence

Change types: non-ui

Proof of change: ../perp-notional-gates injected the cap. This links its
same 223 compiler bytes (metadata argument retyped, unsafe fixture boundary)
to a new complete Rust reconstruction of 0x3d19870..0x3d19a91 via
0x64e4e88 from 0x276d0f0 and 0x5b00f70. The linked replay checks both
symbol extents and actual GOT dispatch. No source window at this VA on base.

Runtime logs: offline.log records commands, target FDEs and bytes, raw
operands, disassembly, Rust object hashes and tests. tier.hex holds only
compiler output. placements.json proposes one first-party assets window.
517/545 raw, 545/545 after the seven recorded signed PC-relative fields
(destination minus end of field). No masks. A preliminary constant slice
iterator built 493 bytes, a scoped for loop built 545 with 411 equal.
Mapping the first row before the loop preserved the target branch order.

Test results: 42,336 cases including all 256 bytes, both empty forms,
wrapped and direct deque, multi-level tree, eight addresses, 1,280 bit
neighbors, zero and saturating factors, equality and exposure rejection.
All 545 single-byte changes and seven wrong destinations rejected.
The oracle reads the actual three threshold pairs and default immediate
and assembles the eight addresses from the 16 SIMD comparisons. The Rust
predicate uses the existing quantity_source::SPECIAL. No captured code ran.

## Implementation and comparison

0x3d19895 calls 0x421a520 only for tag 1. The returned Boolean selects
1 or 3. PDI and local index use quotient and remainder by 10000, compared
with +80 and +16. The +8 array uses a 32-byte stride and +24 u32 table
ID. 0x3d198f2 calls 0x3c43150 and reads the returned reference at +16.
Both callees already have separate windows. The replay checks ID 57
and supplies physical storage there. The trailing fixture pointer has no
claimed native counterpart.

A high-bit-only tag selects tree descent via +456, leaf count +450 and
value byte +24. Otherwise the deque front uses stride 40 and byte +32.
Rust BTreeMap and VecDeque reproduce this layout. Names and unobserved
fields are inferred. Empty or below 10 selects 500000000000. The 48 bytes
at 0x7bbf40 equal the compiler table including padding. Two unsigned
saturating products apply address and order weights.

## Results and limitations

Panic slot 0x64df830 resolves to 0x1680c10. Location 0x64768a8 is
l1/src/perp_meta.rs:163:38. The compiler location tier.rs:37:10 differs.
Only its reference is placed. No claim for external bodies, panic data,
allocation, unwind or whole ELF. Next connect the checked assets metadata
and built-in/custom resolver to the portable order path. No gate change.
