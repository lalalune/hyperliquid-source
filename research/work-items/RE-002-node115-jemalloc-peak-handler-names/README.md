# RE-002: name the two identical jemalloc peak-event handlers by link order

- Component: foundation (dependency `tikv-jemalloc-sys` 0.6.1, jemalloc 5.3.0-1-ge13ca99). Label correction only: no new window, no byte credit, no gate change.
- Target: Linux x86-64 node 115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Issues: #3929, #11390.

## Question

`node115-vendor-63c2d50` and `node115-vendor-63c2dd0` (81 bytes each, already registered, raw-equal) hold the same body,
`d89ef6f1...`. jemalloc compiles two functions to it: `peak_alloc_event_handler` and `peak_dalloc_event_handler`. Both
windows were labelled "one of 2 identical copies ..., e.g. `_rjem_je_peak_alloc_event_handler`". Which is which?

## Result

| Window | Section in `peak_event.pic.o` | Name | Previous linked function |
| --- | ---: | --- | --- |
| `0x63c2d50`..`0x63c2da1` | 232 | `_rjem_je_peak_alloc_event_handler` | `_rjem_je_peak_alloc_postponed_event_wait` (231) |
| `0x63c2dd0`..`0x63c2e21` | 235 | `_rjem_je_peak_dalloc_event_handler` | `_rjem_je_peak_dalloc_postponed_event_wait` (234) |

The old label of `0x63c2dd0` named the alloc handler; it is the dalloc handler.

## Evidence

- Observation: in `RE-002-node115-jemalloc-source-link/linked-comparison.json`, all 1,125 single-name records in 59
  objects are placed in the order of their section index inside their object (0 violations). [names.py](names.py) `verify` recomputes this.
- Observation: the neighbours of the two windows are named records of `peak_event.pic.o` with section indices 229, 230,
  231 and 233, 234. [sections.tsv](sections.tsv) is the `readelf -s` table of that object from a GCC 13.3.0 build of the locked
  `tikv-jemalloc-sys` 0.6.1 crate (`RE-002-node115-vendor-census/gcc-jemalloc061`). For each function it lists the section index,
  length and body SHA-256. Sections 232 and 235 are the two handlers, both 81 bytes with the target body. 235 is the last function of the object.
- Inference: each window fills the one free section index between its neighbours, so the names follow. The two
  bodies are identical, so the bytes cannot decide this; the names rest on link order alone.
- Not used: the direct callers (`0x63eefce` jumps to `0x63c2dd0`, `0x63ef040` to `0x63c2d50`, both inside the registered window
  `node115-native-w2-1709`). Their branch conditions were not decoded.

## Replay

```sh
p=research/work-items/RE-002-node115-jemalloc-peak-handler-names
python3 $p/names.py verify
python3 $p/names.py rebuild SCRATCH_DIR   (needs crates.io once; rebuilds sections.tsv byte for byte)
python3 tests/test_node115_jemalloc_peak_handler_names.py
```

[offline.log](offline.log) holds the outputs. `names.py apply` wrote the two labels into
`research/byte-windows/dep-native-libraries-02.json`. Extents, bytes, sources and tags of the windows do not change.

## Other "one of N identical" native windows

32 more native windows carry that label: blst 12, RocksDB 15, zstd 5. In every one of them the candidates have the same
name (a static helper or template instance copied into several objects or assembly files), so the name is already
right and only the object is open. They are left unchanged.
