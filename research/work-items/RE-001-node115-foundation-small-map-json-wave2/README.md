# RE-001 #3906 · Node #115 `SmallMap` JSON Reader Wave 2

- **Target binary:** `artifacts/node/115/hl-node` (`105,896,032 B`)
- **Target SHA-256:** `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Component:** `foundation` (Issue #3906)
- **Compiler profile:** `rustc 1.95.0`, `--edition=2021`, `opt-level = 3`, `lto = "thin"`, `overflow-checks = true`, vendored `serde_json 1.0.154` + `serde 1.0.229`, **0** `crates.io` registry entries in `Cargo.lock` (verified with empty `CARGO_HOME` `--offline --locked`).

## Result

Expands the `SmallMap<K, V>` JSON deserializer model family (`RE-002-node115-elf-json-small-map`, 37 models) with 15 additional key/value layout stand-ins (transparent scalar opaque keys `S8`/`S2`, `bool`, `()`, `NonZeroU64` niche values, `Bytes<20>` / `Words<2>` keys, and `DropCopy<2>` drop-without-niche values) across two independent offline builds (`work/smw2-a`, `work/smw2-b`; zero object drift).

- **Total matched in replay:** `534` complete `.eh_frame` FDEs (`559,068 B`, `0` ambiguous).
- **Net-new disjoint `foundation` windows registered (`research/byte-windows/foundation-small-map-json-wave2.json`):** **`45` FDEs (`40,094 B`, `36,846 B` raw-equal, `36,554 B` outside relocation fields, `0` extent mismatches)**.

| Role | Net-new FDEs | Net-new Bytes |
| --- | ---: | ---: |
| `SmallMap::deserialize` | 12 | 21,563 |
| `MapVisitor::visit_map` | 18 | 12,212 |
| `MapVisitor::visit_seq` | 14 | 6,121 |
| `drop Result<SmallMap>` | 1 | 198 |

## Rule-H & Provenance Controls

- Every matched FDE is a complete `#115` `.eh_frame` extent reached from a verified `MapVisitor::fmt` vtable (`"a map or a sequence of tuples"`), with 100% non-relocation byte equality, `.rodata` string-constant equality, switch-table equality, `.data.rel.ro` vtable-size equality, and single-role call-graph consistency.
- Zero `crates.io` registry entries in `Cargo.lock`; all 11 crates are workspace-local or patched to in-repo vendored sources under `src/node-runtime/vendor/`.
- Does not change any progress gate (`identity` remains `false`).

## Reproduce

```sh
p=research/work-items/RE-001-node115-foundation-small-map-json-wave2
TMPH=$(mktemp -d)
CARGO_HOME="$TMPH" bash "$p/build.sh" work/smw2-a
CARGO_HOME="$TMPH" bash "$p/build.sh" work/smw2-b
rm -rf "$TMPH"
PYTHONDONTWRITEBYTECODE=1 python3 "$p/replay.py" work/smw2-a work/smw2-b
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests.test_foundation_small_map_json_wave2_115 -v
```
