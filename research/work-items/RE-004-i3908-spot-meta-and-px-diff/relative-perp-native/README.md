# RE-004 #3908 · Link both perpetual relative price adjustments

Assets, Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 59751f6a42e48424f2be84dcbb145a9f70148260. MIT Rust. Static
target analysis and execution of the independent reconstruction only.

## Reproduce

From root with work/ present, versions and compiler flags in offline.log

```sh
D=research/work-items/RE-004-i3908-spot-meta-and-px-diff/relative-perp-native
python3 -B "$D/join.py" >work/relative-perp.log
cmp work/relative-perp.log "$D/offline.log"
cargo test --manifest-path src/node115-assets/Cargo.toml --locked --offline
(cd "$D" && sha256sum -c MANIFEST.sha256)
```

## Evidence

Change types: non-ui
Runtime logs: offline.log, tests.log (checkout prefix shortened).
Test results: 25 asset tests, 19,704 linked calls including 3,044 caught
panics, 8,316 additional comparisons through the locked assets crate.
Proof of change: the parent caller harness supplied a black-box boundary
and the sibling divisor packet checked incoming calls in isolation.
join.py builds the two parent Rust functions with the actual perpetual
metadata projection and NonZeroU64 return in one compilation unit.
Two identical builds. Each compiler section starts at offset zero.
See object hex and JSON per body for digests, offsets and raw results.

## Implementation and comparison

Both ELF .eh_frame callers have 37 raw byte differences each and zero
after placing ten compiler relocations each. No other masking.
The eight constant operands use equal data. The indirect round call
resolves via 0x64e1890 to 0x63efe40. Its 113 bytes agree after placing
two references to verified 16-byte constants. The direct call operand
at +0xe4 in each resolves to local 0x15f00 and respectively

- [0x2891e00,0x2891f46) to 0x2891f50, checked product
- [0x5a00e70,0x5a00fb1) to 0x5a01110, saturating product

The linked divisor matches its own compiler section after resolving
two panic location records and both Rust panic symbols. Target comparison
reuses ../perp-divisor-native including every threshold and precision
guard. All 37 linked operand, data and code mutations rejected.

Exact ratios round the shifted binary64 value at half ties, discard
nonfinite results, clamp to [1,u64::MAX], then recompute the decimal
cap on the shifted value. Remainder subtraction and optional whole-step
advance model the product including saturation. Cases include neighbors
of all price thresholds, half ties, conversion boundaries, both flags,
every size byte and invalid namespace and local index before precision.
metadata-ticks/probe.rs compares both the original divisor and adjusted
price through PerpMeta on the valid subset.

## Limits

Retain existing caller and shared round dependency registrations once.
The first-party divisors remain 497 vs 507 extent mismatches. Panic payloads,
unwind and enclosing metadata ownership remain open. No gate requested.
Next trace construction of the 32-byte row and check which callers supply
its +29 precision byte.
