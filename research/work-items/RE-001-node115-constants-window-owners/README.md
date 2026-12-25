# RE-001 node 115: owners of nine windows registered as constants (partial, issue 3909)

- Target: Linux x86-64 node 115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data, never executed.
- Component: `constants` (audit). Question: do the nine windows below belong to `global_constants/*`?
- Result: no. The registry now names `risk` for six and `foundation` for three. Bodies, hashes, sources and
  relocation records are unchanged; no byte is newly credited and no gate is changed.

| Window | Bytes | Before | Now |
| --- | ---: | --- | --- |
| `0x22e20d0`, `0x3d47cb0`, `0x535bee0` | 110 each | constants, "SpotMarkKind" | risk, `OracleKind` MessagePack `visit_str` |
| `0x25d67b0`, `0x3671210`, `0x50bc2b0` | 659 each | constants, registered 2026-12-23 | risk, `ReferenceOracleKey` MessagePack `Serialize` |
| `0x15474d0` | 89 | constants | foundation, f64 factor selected by the configured AwsName |
| `0x154aa00` | 483 | constants | foundation, api_secrets replica-bucket lookup |
| `0x1568d80` | 86 | constants | foundation, LazyLock initializer for the static cell `0x64f01b0` |

## Observations (records.json, offline.log)

- The three visitors load the relocated name pools `0x642d150`, `0x6479be0` and `0x64a7c68`. Each pool holds
  `Spot`, `Mark`, `ExternalPerp`. The other readers of those pools are the byte-string visitors `0x22e1f90`
  (unregistered), `0x3d47b50` and `0x535bd80` (registered as risk) and serde_json variant readers.
- `0x3d66320`, registered as the risk `OracleKind` Display, writes the same three names. `0x3db4e40`, which builds one
  row per kind, carries the Location `l1/src/clearinghouse/oracle/oracle_kind.rs`.
- The three `ReferenceOracleKey` serializers each call one kind serializer directly (`0x22e3810`, `0x3d4d420`, `0x5361090`). That callee stores
  `Spot`, `Mark` and `ExternalPerp` as immediates and has no other referrer. The other variant's serializer (`0x2751d30`) stores none of them.
- None of the three visitors references a `global_constants/src` Location. The type name SpotMarkKind came from our own
  codec crate, not from the binary.
- `0x15474d0` lies between functions that carry `base/src/short_string.rs` and `base/src/file_mod_time_tracker.rs`
  Locations, `0x154aa00` between `base/src/file_mod_time_tracker.rs` and `base/src/api_url.rs`, and `0x1568d80` directly
  between `base/src/api_secrets.rs` and `base/src/build_mode.rs`.
- `0x154aa00` is called from an FDE with a `node/src/aux.rs` Location. `0x1568d80` has no direct caller; its address is in the
  `.data` cell `0x64f01b0`, which six FDEs use, four of them with `node/src` Locations.

## Inferences

- `ReferenceOracleKey` holds an `OracleKind`, whose source is in `l1`. `l1` uses `global_constants`, so `global_constants` cannot define a type
  that contains it. RE-002-node115-p11-price-key-rmp had put the three serializers under constants because an older Spot/Mark packet did, and called
  the crate unknown. The type is `risk` in RE-001-node115-function-owners/type-owners.tsv (basis `split`: six risk windows against three assets ones),
  so `risk` rather than `assets` is the weaker half of this conclusion.
- The enum is `OracleKind`: same names, same order, same three-way dispatch as the registered Display. The binary does not
  put the type name next to these visitors, so this is an inference.
- A single copy that another crate reaches, emitted among `base` functions, is a `base` function. `base/*` is the
  foundation scope in research/components.json. For `0x15474d0` the only caller `0x1548bb0` has no first-party Location, so its
  owner rests on position alone. An `inline` function of `global_constants` instantiated in a `base` unit would look the same.
- Forcing `STATIC_CONFIG` through vtable `0x6411220` does not show ownership: 141 FDEs outside the constants unit reference it
  (RE-015-node115-constants-incoming-reference-census).

## Effect

Nine windows (2,965 B) leave the constants denominator. RE-015-node115-constants-denominator holds the current count. The `src/node115-spot-mark-codec` crate keeps its path; only the window owner changed.

## Reproduce

    python3 -B research/work-items/RE-001-node115-constants-window-owners/owners.py
    python3 -B tools/run_tests.py --only tests/test_constants_window_owners_115.py

Requires capstone 5.0.x and numpy.
