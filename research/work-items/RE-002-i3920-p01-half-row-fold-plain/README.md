# RE-002-i3920-p01-half-row-fold-plain

Two node #115 functions of shape 44bb4a6f8c (599 B each), compiled from source with Rust 1.95.0 (ThinLTO,
codegen-units = 16, jemalloc), equal to node #115 outside their relocation fields:

| start | bytes | raw-equal | diffs outside relocations | caller | element clone | guard drop |
|---|---|---|---|---|---|---|
| 0x294b670 | 599 | 582 | 0 | 0x22f1582 | 0x296cfa0 | 0x29e5650 |
| 0x4fce240 | 599 | 582 | 0 | 0x5b01942 | 0x50a8b10 | 0x50ef0b0 |

## What the code is

`<Map<slice::Iter<Row>, F> as Iterator>::fold` behind `Vec::extend_trusted` (SetLenOnDrop) for

```rust
v.iter().map(|x| Row { u: x.u, a: x.a, b: x.b, q: x.q, h: x.h.clone(), r: x.r, s: x.s }).collect()
```

over 0x288-byte rows whose head is a `[WideHalf; 2]` (0x128-byte halves) cloned through `[T; 2]::clone`
(`Cloned::next_unchecked`, called twice with the same slice-iterator env; r14 counts initialised halves for the
array guard drop). This is the variant of `research/work-items/RE-002-node115-p07-half-row-map-fold` (0x294ba70,
0x4fceb70) without the exchange of the two u64 at +0x250/+0x258: a disassembly diff of 0x294ba70 against 0x294b670
differs only in the `pshufd xmm0, .., 0x4e` swap, the order of two xmm stores and the GOT displacement.

## Method and limits

- Observed: both bodies equal the one compiled `cl` fold outside 5 relocation fields each (memcpy GOT slot, element
  clone, guard drop, _Unwind_Resume); see `offline.log` and `raw_equal.py`.
- 0x4fce240 reuses the compiled body of 0x294b670: its element clone 0x50a8b10 (1279 B) is a different function from
  0x296cfa0 (1054 B), so only the fold body is claimed, as its label says. Relocation values are decoded from #115.
- Row, WideHalf and the tail field names are layout stand-ins (from RE-002-node115-p08-half-guard-drop); the real
  element type is not identified. Component foundation, dependency rust-core (generic core/alloc code), as in p07.
- The build, object scan and comparison are imported from research/work-items/RE-001-node115-alt-l1map-ops.

Reproduce from the repository root: `python3 -B research/work-items/RE-002-i3920-p01-half-row-fold-plain/rebuild.py` (stored bodies),
`python3 -B research/work-items/RE-002-i3920-p01-half-row-fold-plain/rebuild.py --build DIR` (fresh build), `python3 -B research/work-items/RE-002-i3920-p01-half-row-fold-plain/register.py` (shard check),
`python3 research/work-items/RE-002-i3920-p01-half-row-fold-plain/raw_equal.py` (byte counts).
