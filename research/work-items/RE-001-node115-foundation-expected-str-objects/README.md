# RE-001 node #115: foundation serde Expected &str objects (issue 3906)

Data packet. It registers 26 data windows (416 B, `.data.rel.ro`) in
`research/data-windows/foundation-expected-str-objects.json`: the 16-byte `&str` objects that serde-derived visitors of
six foundation types pass to `Error::invalid_length` (texts like `struct BucketGuard with 2 elements`).

## Observations (from `offline.log`)
- `strs.py --select` reads the "str slice array" targets of the foundation data-closure packet
  (`RE-001-node115-foundation-data-closure/refs.tsv`, 119 targets). It keeps a target when (1) the object is one
  RELATIVE-relocated `&str` whose text is a serde `Expected` string ending in ` elements`, loaded with `lea` from code
  and followed by another referenced object, (2) every loading site lies in a registered window of component
  `foundation`, and (3) `research/work-items/RE-001-node115-function-owners/type-owners.tsv` gives the type to
  foundation by basis file, reviewed, path or proved. 26 kept: BucketGuard 5, BucketLimits 5, DeterministicEma 5,
  LatestValue 5, UniqueKeyState 3, Signature 3 (one object per monomorphised visitor). 93 skipped: 38 not one typed
  Expected string (field-name arrays and other slices), 45 type owner not foundation by those bases, 10 with consumers
  outside foundation.
- `--build` compiles `probe-src/` (one `#[used] static &str` per distinct text, 6 texts) with Rust 1.95.0, release,
  CARGO_INCREMENTAL=0; `--objects` takes the 16-byte `.data.rel.ro` section of each static from the codegen objects
  into `probe.bin` and writes `records.json`.
- `--verify`: 26 of 26 records raw-equal (pointer word zero in the file, length word equal), 416 B. The name address
  in each record relocation is the RELATIVE addend read from #115 `.rela.dyn`, and the text at that address in #115
  equals the probe text.

## Inferences
- The objects belong to foundation because their only readers are registered foundation windows and the type owner
  table gives the types to foundation. Byte equality alone is weak here: any `&str` of the same length has the same
  16 bytes once the pointer is a relocation. The text check against #115 is what ties each window to its string.

## Unknowns
- The text bytes themselves (`.rodata`) are not registered by this packet.
- The 45 objects of types owned elsewhere are left to their owners.

## Reproduce
    python3 research/work-items/RE-001-node115-foundation-expected-str-objects/strs.py --verify
    python3 tools/run_tests.py --only tests/test_foundation_expected_str_objects_115.py
