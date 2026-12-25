# serde_json `from_trait` of the gossip priority reader in node #115 (vendored-crates part 5, issue #11389)

`RE-012-node115-priority-json-5260b00` compiles the derived JSON reader of `NodeGossipPriorityConfig` (0x5260b00).
In #115 that reader is called from 0x5257cb0, a complete 372-byte function: `serde_json::de::from_trait` with the
`StrRead` reader passed by pointer (it copies the 48-byte reader from `rsi`, sets `remaining_depth` 128, calls the
reader, skips trailing whitespace, reports trailing characters through `peek_error` and calls three out-of-line helpers on that path).
Its one caller is `read_from_file<T>` 0x50db930 (reload unit). A second function, 0x1d74720, has the same length and
is called by `read_from_file<T>` 0x26a3930 (hl-node unit); it calls 0x1f20570 instead of 0x5260b00.

| Result | Value |
|---|---|
| Complete functions equal outside relocation fields | 2 (744 bytes) |
| Bytes also equal without masking | 685 (0x5257cb0: 343 of 372; 0x1d74720: 342 of 372) |
| Compiled bodies | 1 (both windows use the same body) |
| Builds compared | 2 separate builds, identical selection (`offline.log`) |

| Address | Bytes | Function |
|---|---:|---|
| 0x5257cb0..0x5257e24 | 372 | `from_trait::<StrRead, NodeGossipPriorityConfig>` (serde_json 1.0.154), calls 0x5260b00 |
| 0x1d74720..0x1d74894 | 372 | the same compiled body; in #115 it calls 0x1f20570 and other drop helpers |

## Build

`build.sh OUT` copies `build.sh` and `priority.rs` of `RE-012-node115-priority-json-5260b00` to `OUT/recipe`,
appends `probe.rs` to that `priority.rs` and runs the copied `build.sh` unchanged into `OUT/b`. `probe.rs` adds one
plain, never-inlined caller of `serde_json::from_str::<NodeGossipPriorityConfig>`. The MIR inliner inlines
`from_str` into that caller, so `from_trait` is compiled as a function of its own (compare
`RE-002-node115-vendored-p05-action-from-str`, where `from_trait` had to be inlined into `from_str`).

## What is and is not shown

- The relocation fields are zero in the objects; they are not filled from the target. `check_location_proof` (from
  `RE-002-i3929-serde-content-visitor-census`) checks that each target operand names an object of the right kind.
  `census.py` verifies both records against the capture; the test flips a byte and changes the extent and checks
  that both are rejected.
- 0x1d74720 reuses the compiled body of the `NodeGossipPriorityConfig` instance for a function with other callees:
  the reader 0x1f20570 (registered by `RE-001-node115-exact-copy-registration` as the same compiled body as
  0x5260b00 with two different callee referents) and other drop helpers. Both callers are `read_from_file<T>` with a
  40-byte `T`, which fits the same type in another codegen unit, but the type of 0x1d74720 is not established, and
  its label says `T`.
- Owner: serde_json generic code. The windows carry `dependency: vendored-crates` and component `node-runtime`, the
  component of the reader 0x5260b00.

## Reproduce

```sh
bash build.sh OUT1 && bash build.sh OUT2
python3 census.py --write OUT1 OUT2
python3 census.py
python3 tools/run_tests.py --only tests/test_vendored_p05_priority_from_trait_115.py
```
