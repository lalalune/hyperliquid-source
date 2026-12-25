# RE-006: user-side FlatMap::next (node 115 0x5acf660)

Rebuilds `<FlatMap<vec::IntoIter<(usize, &Book)>, Sided<..>, _> as Iterator>::next` at
`0x5acf660..0x5acf831` (465 B), the `next` that the registered collector `0x5b838c0` calls twice
(RE-006-node115-user-side-flatmap). It is core code instantiated for a first-party iterator; owner
table: lead `component:assets`; registered as `assets` with dependency `rust-core`.

## Result

- `match.py --generate`: 465 B, 434 raw-equal bytes, equal outside 10 relocation fields
  (40 B masked), 9 of 10 relocation destinations bound (record of `and_then_or_clear` 0x5b293d0,
  drop of `Sided` 0x5b1b100 and lookup 0x58ef290 as registered windows, memcpy and sdallocx GOT
  slots by `.rela.dyn`, `_Unwind_Resume` by its `.plt` stub, panic function by its GOT slot).
- Unbound: the `core::panic::Location` of the pair index `entries[i]` in the flat_map closure.
  The node's Location (0x64bc590) has a 19-byte file name, line 590, column 25; that fits
  `l1/src/spot_meta.rs:590:25`, the spot index Location named in
  RE-004-i3908-b3-balance-and-spend-values (inference, not checked against the file text).
  The model's Location is in `src/lib.rs`.
- A second build into a fresh directory gives the same bytes and named relocations (`--object`).

Window registered: `node115-assets-user-side-flatmap-next-5acf660` in
`research/byte-windows/assets-user-side-flatmap-next.json` (new window; no window covered the
extent on origin/main e640d27065).

## What changed against RE-006-node115-user-side-flatmap

Only the opaque stand-in `lookup` (for the out-of-line 0x58ef290, not compared here):

1. It moved into module `sided`, next to `Sided`. At codegen-units 2 this puts it in the codegen
   unit of `FlatMap::next`.
2. Its by-value `user` argument escapes (`black_box(&user)`). The real lookup keeps the user in the
   iterator it returns.

Observed effect (offline.log here, and RE-006-node115-user-side-flatmap/offline.log for row 1):

| Build | 0x5acf660 next | 0x5b838c0 from_iter | 0x5b293d0 and_then_or_clear |
|---|---|---|---|
| RE-006 crate unchanged, cgu 2 | 473 B, not equal | 654 B, equal | 1277 B, equal |
| this crate, cgu 2 | 465 B, equal | 654 B, equal | 1261 B, not equal |
| this crate, cgu 1 | 465 B, equal | 654 B, not equal | 1261 B, not equal |
| this crate, cgu 16 | 863 B, not equal | 601 B, not equal | inlined |

The unchanged RE-006 lookup gives 473 B with a tail call to the back `and_then_or_clear` and a
duplicated epilogue (RE-006 offline.log, control unmodified). Each of the two changes alone was
tried only in uncommitted scratch builds; no claim is made about them here. None of the unit counts in the table (1, 2, 16) reproduced all three functions in
one build, so `from_iter` and `and_then_or_clear` stay registered from the RE-006 build and are
listed here only by `--control`.

## Reproduce

```
D=$(bash research/work-items/RE-006-node115-user-side-flatmap-next/build.sh $TMPDIR/pk)
python3 -B research/work-items/RE-006-node115-user-side-flatmap-next/match.py --generate $D
python3 -B research/work-items/RE-006-node115-user-side-flatmap-next/match.py --verify
```

`--verify` needs no build. Static analysis only; the captured binary is never run. MIT.
