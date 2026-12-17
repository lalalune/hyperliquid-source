# RE-002-i3929-serde-vec-seq-deserializer-census

- **Issue**: `#3929` (Node #115 acceptance audit: unmatched pure-vendor `.text` FDE coverage)
- **Target**: `artifacts/node/115/hl-node` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Compiler**: `rustc +1.95.0 (59807616e 2026-04-14)` (`--release --offline --locked --target x86_64-unknown-linux-gnu`, `lto = "thin"`, `overflow-checks = true`, `RUSTFLAGS="-C save-temps"`)
- **Attribution**: Strictly `dependency = "vendored-crates"`, `component = "foundation"` (`0` first-party credit, `0` `drop_in_place` glue, `0` `core`/`alloc`/`std` sysroot credit, `0` gate flips).

## Summary

Independent `#![forbid(unsafe_code)]` Rust harness exercising unmodified crates.io `rmp-serde 1.3.0`, `rmp 0.8.14`, `serde 1.0.229`, `serde_core 1.0.229`, and `serde_json 1.0.154` across natural unwinding `Visitor` element types (Copy, Drop, and Niche-bearing layouts from 1 to 256 bytes) inside `Vec<T>`, `VecDeque<T>`, `Box<[T]>`, `Option<T>`, `[T; 2]`, tuples, `BTreeMap`, `HashMap`, and untagged wrappers.

- **New unmatched pure-vendor FDEs**: `19` complete `.eh_frame` `.text` FDEs (`node115-i3929-vs-*`)
- **Total bytes**: `19,499 B` (`18,474 B` raw-equal = `94.74%`, `13` Location-proven FDEs, `0` rejected first-party Location xrefs, `0` overlaps with existing `byte-windows.json` and pending Batches 4–6)
- **Per-crate breakdown**:
  - `rmp-serde 1.3.0`: `6` FDEs (`16,257 B`) — `Deserializer::any_inner` (`3x 2,854 B` + `3x 2,565 B`)
  - `serde_core 1.0.229`: `13` FDEs (`3,242 B`) — `VecVisitor::visit_seq` (`2x 598 B`), `SeqDeserializer::next_element_seed` (`3x 124 B` + `2x 189 B`), `&mut rmp_serde::decode::Deserializer` (`6x 216 B`)

## Reproduction & Verification

```bash
CARGO_TARGET_DIR=work/i3929/proto-serde-seq/target RUSTFLAGS="-C save-temps" \
  cargo +1.95.0 build --release --offline --locked --target x86_64-unknown-linux-gnu \
  --manifest-path research/work-items/RE-002-i3929-serde-vec-seq-deserializer-census/harness/Cargo.toml

(cd research/work-items/RE-002-i3929-serde-vec-seq-deserializer-census && sha256sum -c MANIFEST.sha256)

PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v \
  tests/test_audit_i3929_serde_vec_seq_deserializer_census_115.py
```

## #3929 replay repair (2026-12-17)

On Linux x86-64 at `ca525dd2bdd1548890075e17cafe9bb93f36adc2`, the scoped
unittest failed with `AssertionError: occupied overlap at 0x17bb670`.
The broad occupancy scan treated later comparison observations as new claims.
`RE-010-alt-action-deserializers/comparison.json` explicitly retains matches
already held by other packets; six such observations duplicate this census.
Existing `own_placements` handles registered promotion chains, but these are
unpromoted original windows, so it cannot identify these duplicates.

Static inspection established these six exact FDE ranges (ELF virtual addresses):
`0x17bb670..0x17bb748`, `0x22a57c0..0x22a5898`,
`0x2f402e0..0x2f403b8`, `0x45160c0..0x4516198`,
`0x4791f60..0x4792038`, `0x4d43b30..0x4d43c08`.
Each later row references source 91, offset 1490790, a 216-byte
`deserialize_option` body with SHA-256
`cc082b8e05a139b254ce8d0b5a93a1b47231788075fe5ab2c289c75c71ccab76`.
It is byte-identical to the original census body, with the same PC32 relocation
at offset 70 and PLT32 relocation at offset 160 (both width 4, addend -4).
The scoped test replays all six against the authenticated #115 target and its
parsed FDEs; this establishes duplicate evidence, not additional coverage or
callee/whole-program equivalence.

The original `census.json` pin remains
`c80342a25b339b73a34c7414b53ca55f51155ce4ce17277c02f536d382f4b392`,
and `bodies.bin` remains
`ba5cf45a9988360a046a70e1fadeafd79cdd29127170f7e116d0680fad6a30fd`.
All 19 registry entries are checked against the original delta, without
changing those entries. The later comparison is pinned by the registry at
`fb2e9e353ca9e796c3b5c3624675a363b674c21d04794a97251f3af9d4ea8337`,
and its bodies at
`f620622f18f673e9cf08c025fb62bf49470dd084f75253116a3887ef40bfee3e`.
The repair excludes only authenticated observations with identical bounds,
source symbol, source body and relocation list from this specific comparison.
Other rows and partial overlaps remain occupancy blockers. Changed registrations
or pins fail closed and require a new review.

Validation commands:

```sh
make doctor verify
make index fde-index  # indexes were absent; both authenticate #115
python3 -B research/work-items/RE-002-i3929-serde-vec-seq-deserializer-census/census.py --verify
python3 -B -m unittest discover -s tests -p test_audit_i3929_serde_vec_seq_deserializer_census_115.py -v
git diff --check
make verify
```

The original static replay retains 19 FDEs, 19,499 bytes, 18,474 raw-equal
bytes and all original negative controls. Added controls reject changed target,
source bytes/hash/offset/symbol, relocation, basis, registry bounds and evidence
pins; shortened, shifted and extended comparison ranges remain blockers.
No captured code was executed, no harness was rebuilt, and no prior result or
binary payload was changed. Full suite, catalogue and integration validation
remain coordinator work; no acceptance gate changes are claimed.
