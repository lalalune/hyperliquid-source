# RE-002-i11389-p18-oid-to-key: pretty JSON writer of the order book field `oid_to_key`

- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
  ELF virtual addresses, exclusive ends. Static analysis only; the captured binary was never run.
- Issue #11389 (vendored-crates part p18). Component: orderbook (caller); dependency tag: vendored-crates (published serde_json code).
- No gate change.

**Result.** 1 new window: `0x4669a80..0x466a12b` (1,707 B, 1,600 B raw-equal) **matches outside relocations**. Length, every byte
outside the 27 relocation fields, the unwind program and the (empty) exception table are equal, and every field resolves to the
node address bound to its symbol (`records.json`; `offline.log`). The extent was not registered before (`overlaps.py`, `regcheck.py`).

## Observations
- One direct call each from the two registered BookDirect pretty writers 0x38ccce0 and 0x38cd8c0
  (RE-006-i3912-book-pretty-json), with key `oid_to_key` (10 bytes at 0x7a0359), after the `halfs` field.
- The body is `SerializeMap::serialize_entry::<str, _>` over `serde_json::Serializer<&mut Vec<u8>, PrettyFormatter>`: key through
  `serialize_key` 0x4713ba0, `": "`, then a pretty array of two-element arrays. The rows are 24 bytes (pointer at +8, length at +0x10
  of the field); each row writes the word at +8 and then the word at +0x10; the word at +0 is never read.
- The two numbers go through two different, byte-equal copies of the u64 writer: the first through 0x37be790, the second through
  0x4504e20 (they differ only in the address of the digit table).

## Method and build devices (read before reusing)
`harness/` is a copy of the RE-002-node115-json-entry-rows harness (rustc 1.95.0, opt-level 3, overflow checks, thin LTO, serde 1.0.229,
serde_json 1.0.154, indexmap 2.7.1; package renamed `json_oid_to_key`, built with `--no-default-features`) with these additions:
- `Pm<M64, side::Q64>`: a vector of indexmap-shaped buckets (hash, key, value) written through an inlined (key, value) iterator,
  key and value both derived `u64` newtypes (other `u64` pairs were added as probes, see `PU` in main.rs).
- The value type lives in its own module `side`, and the harness is built with 8 codegen units. Then the value writer is in another
  codegen unit and is imported by ThinLTO, so the instance calls that unit copy of the u64 writer for the value and its own copy for
  the key, as the node does. Same harness at 4 and 6 units: equal bytes, but both calls go to one copy, so the binding is
  rejected (negative controls in `offline.log`). These are build devices, not claims about the node source layout.
- MergeFunctions folds several of the probe instances into one body; the `M64`/`side::Q64` instance keeps its own.

## Inferences
- Type: a map from an order id to a second u64, written as a sequence of pairs, field `oid_to_key` of the order book. The concrete
  node types are not established; `M64` and `Q64` are stand-ins of the same size and writer.
- The row layout (hash word first) fits an indexmap 2.x bucket of two u64 values.

## Reproduce

    cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-002-i11389-p18-oid-to-key/harness/Cargo.toml
    python3 -B research/work-items/RE-002-i11389-p18-oid-to-key/verify.py --rebuild --controls

`verify.py` alone replays `bodies.bin` and `records.json` against the node. Test: `tests/test_i11389_p18_oid_to_key_115.py`.
`verify.py` is the RE-002-node115-json-entry-rows verifier, unchanged.
