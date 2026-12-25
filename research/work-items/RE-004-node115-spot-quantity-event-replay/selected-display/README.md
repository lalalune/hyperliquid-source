# RE-004 #3908 — Selected spot event status text

Assets, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 647f2a90888e0fdae23a9b4c019932d07a5f7b5d. Static offline only.

## Reproduce

From repository root with work/ present

```sh
d=research/work-items/RE-004-node115-spot-quantity-event-replay/selected-display
bash "$d/run.sh" > work/display25
cmp "$d/offline.log" work/display25
cargo test --offline --locked --manifest-path src/node115-spot-scalar-conversions/Cargo.toml
```

Two runs agreed. Tool versions, fixtures, ELF relocations and unmasked
objdump ranges are in offline.log. Only independent Rust runs natively.
The interpreter uses the parent static checks and tools/x86_115.py.

## Evidence

ELF VAs. Within [0x2d301b0,0x2d3082e), the call at 0x2d30347
uses slot 0x64e80f0, resolved to FDE [0x41c9b70,0x41c9f5b).
Unlike BT at 0x2d302ef, dispatch indexes signed dword offsets at
0x7c63cc with the full sign-cleared negative word. Nonnegative
input selects 2. Only sign-set indices 0,3–7,9,18–26 are included.
Fifteen arms tail-call the string writer (vtable 0x64512e0 +24,
0x2cefa50) with an explicit slice. Arm 6 at 0x41c9e3b takes
references to the following two words in order. The format program
at 0x445f56 has a 56-byte prefix, two default arguments separated
by @ and a final dot. Both arguments use 0x44dbe80, whose nested
single argument points through 0x64e0a78 to the scalar double load
at 0x1688743. The default f64 Display interpretation is inferred.

## Implementation and comparison

Previously journal_tag200 required externally supplied text.
Tag200Status in src/node115-spot-scalar-conversions/src/indexed.rs
now supplies Display from three event words. The checked constructor
excludes unselected indices and high-bit aliases before dispatch.
This is a Rust domain restriction, not a native bounds check.
check.rs connects it to journal_tag200 and verifies removal or retention.

The oracle interprets dispatch and separately follows the nested
wrapper with a relocated reference. It records fixed slices at the writer
and models the format engine at 0x1680500 with exact short decimal
fixtures using Python rendering without trailing .0. Both sink outcomes
are injected. This does not test arbitrary f64 conversion or allocation.

## Results and limitations

36/36 journal cases, 256/256 domain controls and 22 crate tests passed.
Changed tick text and swapped quote fields both failed as intended.
No whole-body comparison, normalization, registry or gate request.
Other variants and writer internals remain open. Next compare compiled
f64 Display at 0x1688740 and both of its direct destinations.
