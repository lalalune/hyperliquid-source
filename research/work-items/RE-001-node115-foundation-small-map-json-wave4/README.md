# RE-001 #3906: JSON map readers that keep a second copy of the visitor result

Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
`RE-002-node115-elf-json-small-map` left readers of the text `a map or a
sequence of tuples` open because they have another stack layout (frame 0x90
instead of 0xa0). What in the source or build makes them differ?

## Result

[Replay](replay.py) matches 46 complete #115 FDEs of `SmallMap::deserialize`,
79,672 bytes. All 72,680 bytes outside relocation fields are equal; 73,144 are
equal before placement. These are the only windows this packet registers.
No gate changes.

The map source is unchanged: the RE-002 crate, used by path. The difference
comes from how rustc splits the crate into codegen units.

* `deserialize_any` moves the visitor result into a temporary that is dropped if
  `end_seq` or `end_map` unwinds. LLVM folds both copies into one slot only if it
  can see that the drop does not keep the pointer.
* That needs the body of `BTreeMap::drop`. ThinLTO imports it into the unit of
  the reader only while it is small. If `btree::navigate` shares a unit with
  `btree::map`, `LazyLeafRange::take_front` and `init_front` are inlined into it
  before linking. Then the second copy stays.
* [main.rs](src/main.rs) therefore instantiates the JSON parser for 40 unrelated
  readers (`Ballast`). They enlarge the unit of `serde_json::de`, so that with 4
  units the small B-tree units merge with each other.

This explanation is an inference from scratch builds. The committed evidence is
the byte match: `value` and `reference` (4 units) give the 0x90 frame,
`value_split` (6 units) gives the 0xa0 frame for the one reader of 41-byte pairs.

Keys and values are stand-ins for size, alignment and drop. They do not identify
the types. Panic locations are only checked to lie in RELRO. LSDAs are not
compared.

Still open with the same text: 0x2d6b250, 0x2d7ac80, 0x2d7b3a0, 0x3c98000,
0x3cb0dd0 and 0x4d9d3b0. Their visitors or drops are inlined differently.

## Reproduce from the repository root

```sh
p=research/work-items/RE-001-node115-foundation-small-map-json-wave4
for d in work/smw4-a work/smw4-b; do bash "$p/build.sh" "$d"; done
python3 -B "$p/replay.py" work/smw4-a work/smw4-b
python3 -B -m unittest -v tests/test_foundation_small_map_json_wave4_115.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Replay without build arguments checks the retained object bodies. `--write` with
both builds regenerates the records, the bodies and the window shard.
