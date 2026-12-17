RE-001: node 115 serde_json pretty `serialize_entry` writers for more entry strides
=====================================================================================

- Component ID: foundation, dependency `vendored-crates` (serde_json 1.0.154: generic `Compound<&mut Vec<u8>, PrettyFormatter>::serialize_entry` instantiated for map values that iterate `(K, V)` entries)
- Target release and full SHA-256: Linux x86-64 hl-node 115, `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Claim status: observation (byte comparison against independently compiled bodies) plus explicit unknowns
- Registry: 184 new windows, 64,093 bytes, in the shard `research/byte-windows/foundation-json-entry-variants.json` (ids `node115-jsonentry-variant-*`). None overlaps a window registered before this packet; FDEs that already belong to a registered window are skipped.

Question
--------

RE-008 (`RE-008-node115-consensus-referenced-helpers`) registered 95 serde_json entry writers. Each writes one JSON map key and then a value that iterates either a `VecDeque<(K, V)>` or a `BTreeMap<K, V>` through an out-of-line `collect`. A shape census over the FDE index (instruction sequences with immediates masked) found 127 (at the first registration) unregistered complete `.text` FDEs that repeat those writers and differ only in the entry stride: the `imul` immediates or `shl` amounts that turn a deque index into a byte offset. RE-008 compiled the strides it needed and no others. Does the same probe crate, compiled by rustc 1.95.0 for other strides, reproduce those FDEs?

Method
------

`build.py --generate` writes `src/lib.rs` from RE-008 `fields.rs` (the `Table`/`Iter`/`collect` code and the `field!` macro, verbatim) with one writer for each stride from 8 to 0x180 in steps of 8 (key `u64`, value `Field<N>`, alignment 8). `Cargo.toml` and `Cargo.lock` are RE-008's, renamed; the dependencies are the vendored `serde 1.0.229` and `serde_json 1.0.154` in `src/node-runtime/vendor`. `--build` compiles the crate exactly as RE-008 `verify_helpers.py` does (offline, locked, release, `--emit=obj`, `-Crelocation-model=pie`, the same `--remap-path-prefix`), once in each of RE-008's two modes (`base`, and `optimized` with `-Cpasses=default<O3>`). It stores the 96 entry writer bodies and their relocations in `bodies.bin` and `bodies.json`.

`--match` (or `--register`) first recompares the 95 registered RE-008 entry windows against the compiled bodies of the same length. The relocation destinations of the reproduced ones (key writer, panic literal, `Location`, `panic` GOT slot, capacity helper) form the allowed binding sets. It then compares every unregistered complete `.text` FDE with each compiled body of the same length using `tools/byte_progress.compare`. A window is accepted only if:

1. the comparison is relocation-qualified: every byte outside the six recorded four-byte relocation fields is equal;
2. the five non-`collect` relocation fields resolve to exactly the destinations of one registered RE-008 window;
3. the `collect` call field resolves to a `.text` FDE start.

Result
------

See `offline.log` for the commands and raw output.

| Metric | Value |
| --- | ---: |
| Compiled bodies (48 strides x 2 modes) | 96 |
| Registered RE-008 entry windows recompared / reproduced by this crate | 95 / 79 |
| Accepted new windows | 184 |
| Bytes compared | 64,093 |
| Raw-equal bytes | 59,964 |
| Strides with windows (bytes) | 0x10, 0x18, 0x20, 0x28, 0x30, 0x38, 0x40, 0x48, 0x50, 0x60, 0x68, 0x70, 0x78, 0x88, 0x98, 0xa0, 0xa8, 0xb8, 0xd0, 0x130 |
| Binding groups (canonical key writer sets) | 3 (42 / 43 / 99 windows) |
| Relocation fields equal to a registered binding | 920 |
| `collect` call fields (identity unverified) | 184, to 180 distinct FDE starts |
| Candidates rejected on a destination check | 0 |

All 184 windows match a `base`-mode body. Two clean builds produced the same `bodies.bin` SHA-256 (both recorded in `offline.log`). The first registration (127 windows) took exactly the 127 serialize_entry hits of the masked shape census at that time. See the update below for the other 57.

Update: 57 windows after the rule (h) retirement
-------------------------------------------------

At the first registration, 57 further FDEs of this family (all in the third binding group, `node115-re008-referenced-506a430`) were already covered by upper-twin windows of the `RE-001-node115-upper-twins*` packets, so `--match` skipped them as overlapping. Commit fe03a5a501 (#3929) retired 974 upper-twin windows under rule (h), because those windows reused a sibling's target bytes as source while a masked site resolved to a different address. The 57 FDEs were among them. A rerun of `--register` on current main now accepts them. Each is compared against this packet's own compiled body for its stride, not against sibling bytes. It passes the same three acceptance rules: all non-`collect` relocation fields resolve to exactly the destinations of the registered binding window, and the `collect` field resolves to an FDE start. The figures above and `offline.log` are from that rerun: 184 windows, previously 127.

Inferences
----------

- Each window is `serialize_entry` with a `&'static str` key and a map-like value whose deque or B-tree entries have the recorded stride and alignment 8. The harness type `(u64, Field<N>)` is a layout-equivalent representative, not the original key/value type.
- The three binding groups are the three copies of serde_json key writer and capacity helper that RE-008 already identified (`GROUPS` in RE-008 `verify_helpers.py`).

Unknowns and limitations
------------------------

- The original value types and the identity of the 124 `collect` callees are not established. Those fields count as relocation-qualified bytes only.
- 16 registered RE-008 entry windows are not reproduced by this crate's two modes (they need RE-008's own bodies; not investigated here).
- Caller-based ownership is not established. The windows carry the foundation component with the `vendored-crates` dependency tag (serde_json 1.0.154); a matching generic library writer is not foundation completion.
- No gate is requested. The foundation `identity` gate remains false.

Reproduce
---------

```sh
make fde-index
python3 research/work-items/RE-001-node115-foundation-json-entry-variants/build.py --generate --build --match
python3 -m unittest tests/test_foundation_json_entry_variants_115.py
```

`--build` needs the rustc 1.95.0 toolchain; it is offline and uses only the vendored crates (output in `work/jsonentry-target`). The test needs only the committed files and the target.
