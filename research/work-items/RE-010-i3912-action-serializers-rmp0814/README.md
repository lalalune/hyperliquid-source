# RE-010 · `#3912` `action-wire` `rmp 0.8.14` Action Serializer Byte-Match Wave

Issue `#3912`, component `action-wire`. Target: Linux x86-64 `artifacts/node/115/hl-node` #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static analysis only;
the captured node binary was never executed.

## Root Cause & Result

`RE-010-alt-action-serializers/harness/Cargo.toml` pinned `rmp-0.8.15` (`src/node-runtime/vendor/rmp-0.8.15`),
whereas `#115` links `rmp-0.8.14` (vendored at `src/node115-db/vendor/rmp-0.8.14`, with `paste-1.0.15`
vendored at `src/node115-l1-block-number-precompile/vendor/paste-1.0.15` — **0 `crates.io` registry entries**
in `harness/Cargo.lock`).

Rebuilding `src/node115-alt-trading-action-serialize` against vendored `rmp-0.8.14` (plus `extra_writers.rs`
covering `BufWriter<File>` and compact MessagePack writers) across CGU limits `(24, 16, 12, 6, 3, 2)`
default and `(16, 7, 4, 2)` `inline-maps` (`rustc +1.95.0`, `opt-level=3`, `overflow-checks=true`, `lto="thin"`)
recovers **212 previously unregistered `#115` `.eh_frame` FDEs (`+120,541 B`, `112,961 B` = `93.71%` raw-equal, `0` non-relocation byte diffs)**:

| Scope | FDEs | Bytes | Component | Dependency |
| --- | ---: | ---: | --- | --- |
| First-party `node115-alt-trading-action-serialize` | 194 | 114,394 B | `action-wire` | — |
| Library generics (`rmp 0.8.14` / `rmp-serde` / `serde`) | 18 | 6,147 B | `foundation` | `vendored-crates` |
| **Total registered (Rule-H strict)** | **212** | **120,541 B** | — | — |
| Withheld by strict Rule H (`other_callees`) | 43 | 21,087 B | — | withheld |

## Verification & Rule-H Strictness

- Every non-relocation byte matches `#115` 100% (`0` non-relocation diffs).
- Every literal and jump-table operand agrees via `RE-010-alt-action-serializers/rebuild.py::refers()`.
- Distinct compiled writer monomorphizations (e.g., `&mut Vec<u8>` vs owned `Vec<u8>`, where `rmp::encode::write_str` is `650 B` vs `532 B`) are separated **only** when `100%` of compiled PLT32 callees in that single binary build match the target's actual `#115` callee FDE sizes (`0` mismatches).
- All remaining reused copies pass `RE-010-alt-action-deserializers/rebuild.py::other_callees()` (strict Rule H over PLT32 and GOT calls); 43 failing copies (`21,087 B`) remain honestly withheld in `records.json["rule_h_withheld"]`.
- `rebuild.py --self-test` rejects 5/5 negative controls (flipped non-reloc byte, shortened FDE, corrupted literal, corrupted compiled callee-size signature, registry entry check).

## Replay

```sh
python3 research/work-items/RE-010-i3912-action-serializers-rmp0814/rebuild.py --self-test
python3 -m unittest tests.test_action_wire_i3912_serializers_rmp0814_115
```

**Ownership correction (#3906):** the windows compiled from `L1Map<K, V>`'s own serde code are now registered under
`foundation`, because `L1Map` is a `base` type. Counts above that call them action-wire predate this. The byte
comparisons did not change.
