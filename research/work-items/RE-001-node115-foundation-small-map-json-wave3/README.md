# RE-001 #3906 · Node #115 `SmallMap` JSON Reader & Drop Wave 3

- **Target binary:** `artifacts/node/115/hl-node` (`105,896,032 B`)
- **Target SHA-256:** `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Component:** `foundation` (Issue #3906)
- **Compiler profile:** `rustc 1.95.0`, `--edition=2021`, `opt-level = 3`, `lto = "thin"`, `overflow-checks = true`, `codegen-units = 16`, vendored `serde_json 1.0.154` + `serde 1.0.229`, **0** `crates.io` registry entries in `Cargo.lock` (verified with empty `CARGO_HOME` `--offline --locked`).

## Result

Combines an expanded `SmallMap<K, V>` JSON reader model set (`Bytes<20>, f64`; `Bytes<32>, ()`; `Bytes<32>, bool`; `String, Option<String>`; `S8, f64`) with a standalone `drop_only` target (`src/bin/drop_only.rs`, `codegen-units = 16`, out-of-line `BTreeMap::IntoIter::next`) that reproduces the `294 B` inlined-`BTreeMap::drop` `drop_in_place::<Result<SmallMap<K, V>, Error>>` family across two independent offline builds (`work/smw3-a`, `work/smw3-b`; zero object drift).

- **Total matched in replay:** `533` complete `.eh_frame` FDEs (`537,147 B`, `0` ambiguous).
- **Net-new disjoint `foundation` windows registered (`research/byte-windows/foundation-small-map-json-wave3.json`):** **`46` FDEs (`18,236 B`, `16,835 B` raw-equal, `16,728 B` outside relocation fields, `0` extent mismatches)**.

| Role | Net-new FDEs | Net-new Bytes |
| --- | ---: | ---: |
| `drop Result<SmallMap>` | 35 | 10,192 |
| `MapVisitor::visit_map` | 4 | 3,273 |
| `MapVisitor::visit_seq` | 6 | 3,030 |
| `SmallMap::deserialize` | 1 | 1,741 |

## Reproduce

```sh
p=research/work-items/RE-001-node115-foundation-small-map-json-wave3
TMPH=$(mktemp -d)
CARGO_HOME="$TMPH" bash "$p/build.sh" work/smw3-a
CARGO_HOME="$TMPH" bash "$p/build.sh" work/smw3-b
rm -rf "$TMPH"
PYTHONDONTWRITEBYTECODE=1 python3 "$p/replay.py" work/smw3-a work/smw3-b
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests.test_foundation_small_map_json_wave3_115 -v
```
