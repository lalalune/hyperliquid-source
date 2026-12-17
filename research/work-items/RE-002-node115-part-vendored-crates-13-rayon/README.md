# RE-002 #3929 · rayon jobs of part vendored-crates-13

Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
Question: which argument and result layouts do the unmatched rayon job functions have?

## Observations

- `0x56693e0` (761 bytes, 8 copies) takes seven words from its job and frees a list of 40-byte nodes whose vectors
  hold 20-byte elements. `.filter(..).map(..).collect::<Vec<[u32; 5]>>()` over a slice gives the same body.
- `0x2a11980` (520 bytes, 5 copies) moves eight words into a join closure and stores a 48-byte pair.
- `0x3b84d00` (1,222 bytes, 19 copies) and `0x35c91b0` (1,282 bytes) are the join closures themselves.
  `RE-002-node115-deps-wave-join` left both open. Filtered collects reproduce them. `0x35c91b0` differs from its
  1,282-byte siblings (`0x35cd200` and four copies) in one shift count: its elements are 40 bytes, theirs 20.
- The size sweep in `src/jobs.rs` varies element and source sizes over collect, for-each, reduce and sort.

## Result

`src/jobs.rs` is an independent program over rayon 1.10.0 and rayon-core 1.12.1. It was built at 16, 1, 2 and 4 codegen
units. 73 complete FDEs that had no window (56,338 bytes, 51,058 raw-equal, 28 compiled shapes) match outside their
relocation fields: 70 of rayon-core, 1 of `LinkedList`, and 2 thread-local accessors of core. 16 of them
(10,699 bytes) are on the list of part 13. The others are copies of the same shapes or functions of the same jobs.

## Limits

- The element types and closures are stand-ins. A match fixes sizes, alignment and drop shape, not the node type.
- Relocation fields are compared by position and kind only. No call target or data address is claimed.
- No matched function refers to a first-party panic location. Versions are the ones built here.
- Open in this part: `0x2a164e0`, `0x2a16bd0`, `0x2a17900`, `0x2a14830`, `0x2a18510` and the two copies of the first.

## Replay

```sh
p=research/work-items/RE-002-node115-part-vendored-crates-13-rayon
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/census.py"
python3 -m unittest tests/test_part_vendored_crates_13_rayon_115.py -v
python3 "$p/census.py" --build work/a && python3 "$p/census.py" --build work/b
python3 "$p/census.py" --write work/a work/b
```

`--write` skips functions that other packets have registered since, so a later run can select fewer rows.
Raw output is in [offline.log](offline.log): the last selection there is the registered one, made after 14 functions
of the first had been registered by others. No component gate changes.
