# RE-011 · #3917 · Vote tracker entry lookup

Linux x86-64 hl-node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
How do the two vote trackers find or place an entry, and when does their map
change form?

## Result

[SmallMap::entry](../../../src/bridge/src/small_map.rs) compiles to both
lookups. A tree with fewer than 32 rows becomes flat first. A flat map with
64 or more rows becomes a tree, but only if the key is new. The result is a
vacant or an occupied place in the form the map has then.

| VA | Role | Bytes | Outside RELA fields | Raw equal |
| --- | --- | ---: | ---: | ---: |
| 0x3ccc690, 0x3cd0480 | find or place an entry | 1229 each | 1173/1173 | 1178 |
| 0x387ee10 | build a tree from signature rows | 469 | 409/409 | 414 |
| 0x388d4b0 | build a tree from vote rows | 475 | 415/415 | 420 |
| 0x451e6e0, 0x451d640 | collect ordinary voters | 423 each | 387/387 | 387 |
| 0x4532de0, 0x4531b70 | release a slice of rows | 308, 292 | 280/280, 264/264 | 281, 265 |
| 0x3da77d0, 0x3da3970 | release a vector of rows | 292, 308 | 264/264, 280/280 | 265, 282 |
| 0x4532890, 0x4530f10 | release one row, slice copy | 204 each | 184/184 | 185 |
| 0x3d8bc80, 0x3d8a730 | release one row, vector copy | 204 each | 184/184 | 185 |

In each pair the signature tracker comes first. That is 6,264 bytes in 14
functions. [Batch 22](../RE-011-node115-bridge-identity-batch-22/) had left
the two voter collectors open, one byte short.

That byte was a call through the GOT to the standard sort. rustc reuses
`inline(never)` instances from upstream crates and calls them that way. So
some crate below the bridge already sorts these row types.

[Four new tests](../../../src/bridge/tests/small_map.rs) cover places in both
forms and the limits at 32 and 64 rows.

## Verification and limits

- [verify.py](verify.py) follows the compiled calls from each root and checks
  GOT slots, imports and source locations. Each compiled symbol must stand
  for one target function. 124 omitted masks and 400 changed bytes are
  rejected.
- Destinations were read from the target, not predicted, so the windows are
  relocation qualified. 496 relocation bytes stay masked.
- Two builds are needed. `upstream` makes the [layout](layout/lib.rs) crate
  instantiate the sorts, which the collectors need. It also moves the
  probe's tree release behind the GOT, so the lookups and row releases come
  from the build without it. Import limit and codegen units are defaults.
- The two voter collectors are equal outside relocation fields. Only their
  callees, which are not matched yet, tell them apart.
- Filling a vacant entry is not covered. Names are inferred. The rest of the
  bridge denominator is outside this result. No gate changes.

## Offline replay

Rust 1.95.0. Nothing here is executed.

```sh
p=research/work-items/RE-011-node115-bridge-identity-batch-23
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py"
cargo +1.95.0 test --offline --locked --manifest-path src/bridge/Cargo.toml
```
