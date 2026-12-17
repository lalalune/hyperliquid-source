# RE-001 #3913 · max_stake_discount code generation

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Can a real floating-point field reproduce the existing Wave 1 census
`Discount(u64)` formatter window and its two calls? The static replay uses
the census Rust 1.95 ThinLTO and overflow settings and the non-inlined
Debug leaf technique from RE-001-node115-first-party-debug-wave1-census/main.rs.
It regenerates the original nine-line f64 probe from discount.rs, checking
its source hash. No archived object, parent packet or target execution needed.

From repository root after `make fde-index` run

```sh
d=research/work-items/RE-001-node115-fees-discount-debug/codegen
python3 "$d/check.py" > work/discount.log && diff -u "$d/offline.log" work/discount.log
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

## Observations

The parent at ELF VA 0x36ccc20 references max_stake_discount and the
0x646a1e0 vtable whose +24 slot resolves to 0x3713980. Direct f64 produced
573 bytes. A transparent f64 with Debug on Rate produced 295. Neither
extent was aligned or scored. Exploratory builds also missed with a manual
debug_tuple and borrowed field wrapper (292, calls at +0x74/+0xda),
or direct f64 with opt-level 2 or LLVM inline thresholds 50 or 150 (41).

Moving the non-inlined implementation to &Rate preserves the reference
slot at rsp+8 and both direct calls in derived Debug. The live object
matches the census outer hash and the helper matches the same object's
&f64 formatter before relocation. See offline.log for both complete body
hashes, object relocations, constants and negative checks.

| ELF VA | Raw equal bytes | After placement |
|---|---:|---:|
| 0x3713980 | 263/293 | 293/293 |
| 0x46dc810 | 103/127 | 127/127 |

Two relocation-only matches, zero raw matches, zero unmatched across
these two selected FDEs. Only the eight and six recorded PC32/PLT32
operands are placed using S+A-P and observed target destinations.
The helper +0x33 uses -5 for a trailing immediate. Every individual
+8 destination shift and one opcode flip per body fail equality.

## Limits

Rate is an independent way to force the observed ABI and call boundary.
The original type and build flags remain unknown. Placement assumes #115
addresses. Data checks cover the name, punctuation, float constants and
24-byte PadAdapter header. Next compare the three listed Write methods
and three float conversion callees. No linked image, behavior, new
coverage or gate claim.
