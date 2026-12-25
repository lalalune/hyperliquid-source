# RE-015 node 115: audited `constants` window set and `total_function_windows` (#3909, Step C3)

- **Component**: `constants` (issue #3909). **Target**: `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data, never executed.
- **Claim status**: the window counts below are observations recomputed by `audit.py` from the ELF and the
  committed pins. That the set is complete is an inference bounded by the methods listed under *Limits*.
  This packet changes no gate.
- **Progress record**: `research/progress.json` holds first-party counts `total_function_windows: 58`,
  `raw_equal_bodies: 38`, `normalized_only_bodies: 20`, excluding the 27 dependency-lane windows. The first pin had 47, 43 and 4,
  until six windows moved to their real owners
  ([RE-001-node115-constants-window-owners](../RE-001-node115-constants-window-owners/README.md)): three OracleKind
  readers to `risk` and three `base` functions to `foundation`. Two derived Debug bodies of Chain came in: `0x57d15b0`
  (registered by RE-001-node115-exact-copy-registration) and `0x564d360`
  ([RE-015-node115-chain-debug-564d360](../RE-015-node115-chain-debug-564d360/README.md)). The last 14 are the
  decoders of [RE-015-node115-chain-awsname-decoders](../RE-015-node115-chain-awsname-decoders/README.md): 12 moved here from dex-registry, exchange, action-wire and
  foundation, one (`0x14bceb0`, 3,442 B) is new, and one (`0x268fe60`) had moved before without being counted.
  Three MessagePack serializers of the oracle price key (`0x25d67b0`, `0x3671210`, `0x50bc2b0`) were registered here on 2026-12-23 and are `risk`
  now, by the evidence in RE-001-node115-constants-window-owners. They never entered these counts. The test `test_progress_json_matches_records` keeps the
  numbers tied to `records.json`.
- **Issue 3909 item 1**: `0x14c1cb0` (637 B), the derived integer reader of AwsName, is in `D`
  ([RE-015-node115-aws-name-visit-u64](../RE-015-node115-aws-name-visit-u64/README.md)). The text census below found it
  independently.

## Definition of the denominator

`D` = every node #115 byte-window whose registry component is `constants`, pinned in `windows.json`
(live registry at `--write` time). `audit.py` checks that each of the 85 windows

1. is a complete `.eh_frame` FDE extent of #115 (0 not-FDE, 0 overlaps, 0 duplicates, 57,466 B), and
2. has a body whose SHA-256 equals the registry's `target_body_sha256`.

| Split | Windows | Bytes |
| --- | ---: | ---: |
| first-party (no `dependency` tag; progress-table denominator) | 58 (38 raw-equal, 20 normalized-only) | 47,317 B |
| dependency lane inside the constants CGU (`vendored-crates` 16, `rust-core` 7, `rust-std` 2, `rust-alloc` 2) | 27 (all raw-equal) | 10,149 B |
| **total in `D`** | **85 (65 raw-equal, 20 normalized-only, 85/85 relocation-qualified)** | **57,466 B** |

Normalized-only (relocations placed, not byte-equal before masking): `0x14be160` (1,223 B), `0x14be630` (2,800 B),
`0x14c1cb0` (637 B), `0x14c2880` and `0x57d15b0` (47 B each), `0x564d360` (44 B), and the 14 decoders
above (11,205 B). Whether a window counts as `raw_equal` is the generated
`research/catalogue/byte-coverage.json` flag; this packet does not decide it.

## Zero unattributed gaps, as far as the four binary-derived inventories reach

- **CGU `0x1772f80..0x1778ad7`**: the 40 node FDEs in the span plus `Chain::fmt` `0x1778c60` are exactly the gate-closure
  inventory (41). 39 are in `D`. The other 2, `0x1775ee0` (`Deserializer::peek_error`, 102 B) and `0x1776c20`
  (`Deserializer::error`, 71 B), are registered under `foundation` and are excluded from `D`: they are `serde_json`
  dependency-lane bodies, reproduced from the vendored crate version in
  [RE-015-node115-constants-serde-json-residual-pair](../RE-015-node115-constants-serde-json-residual-pair/README.md)
  without patching any registry crate. Unaccounted CGU FDEs: 0.
- **Own-anchor census** (pinned [RE-001 census.json](../RE-001-node115-constants-scope-census/census.json): FDEs with a
  capstone-confirmed operand on a `global_constants` Location, the AwsName tables or the f64 table): 9 FDEs, 7 in `D`, 2 disposed
  (`0x2e11b00`, `0x15474d0`). Unaccounted: 0.
- **Text and name-pool census** (`text_anchor_census`, recomputed from the binary): every FDE that references
  "variant index 0 <= i < 79", "enum Chain" or "struct StaticConfig", directly or through a relocated pointer cell, or one
  of the six relocated name pools of Chain (4) and AwsName (2), or one of the five name-pointer arrays of Chain. 66 FDEs:
  25 in `D`, 40 registered under `action-wire` (struct-hash functions that inline the Chain name lookup) and `0x3bc9b20`, one more of those
  that lost its window in RE-005-node115-wire-low-wave1-withdrawal and is disposed below.
  **Unaccounted: 0.** Before `0x14c1cb0` was registered this census reported it as the only gap; the earlier census missed it
  because it touches only its error text.
- **Decoder census** (`decoder_census`, from the records of RE-015-node115-chain-awsname-decoders): 21 functions reach a Chain or AwsName field visitor
  through a library enum adapter. 17 are in `D` and 4 are rmp-serde `deserialize_enum` generics. **Unaccounted: 0.** They hold no name
  or anchor themselves, so the two censuses above cannot see them; that is how `0x14bceb0` stayed without a window until 2026-12-23.
- **Out-of-CGU unwind**: the 35 out-of-CGU windows of the earlier set, six of them now owned elsewhere, have an unwind
  comparison; `0x57d15b0` and `0x564d360` have none (C2, `58a9259d94`; 32 in
  [RE-015-node115-constants-out-of-cgu-unwind](../RE-015-node115-constants-out-of-cgu-unwind/README.md), 3 in
  [RE-015-node115-constants-codec-unwind](../RE-015-node115-constants-codec-unwind/README.md)), complementing the
  44/44 CGU unwind FDE match in
  [RE-015-node115-constants-cgu-unwind-identity](../RE-015-node115-constants-cgu-unwind-identity/README.md) (where
  the single 4-byte trailing `DW_CFA_nop` pad delta on dependency-lane FDE `0x1774dd0` has identical CFA semantics).
  Data tables `0x4671d0` (79 `f64`, 632/632 raw-equal) and `0x63f8788` (79 `AwsName`, 632/632 non-relocation bytes)
  are matched from `src/global-constants` in C1 (`aabb3b907f`,
  [RE-015-node115-constants-table-data-identity](../RE-015-node115-constants-table-data-identity/README.md)).

## Dispositions (`records.json` -> `dispositions`, recomputed with capstone)

| FDE | B | Constants operands | Disposition |
| --- | ---: | --- | --- |
| `0x2e11b00` | 8,506 | exactly 2 `aws_name.rs:213:29` Location uses (`0x2e13a24`, `0x2e13a3f`) and 2 `"not implemented"` literal uses; 0 table operands; 0 direct calls into `D` | **Excluded, caller-owned.** The validator-pair disconnect monitor reached from `0x2af77f0`. The only constants content is the inlined `assert_non_local_chain` (`unimplemented!()` iff `chain == Local`, implemented and tested in `src/global-constants`). |
| `0x2c7ee90` | 613 | 0 own-anchor operands; 1 `STATIC_CONFIG` operand | **Excluded, STATIC_CONFIG consumer** (`node_config.json` watcher constructor). Partial rebuild stays in [RE-015-node115-node-config-watcher](../RE-015-node115-node-config-watcher/README.md); not a constants function. |
| `0x2c7f100` | 595 | 0 own-anchor operands; 1 `STATIC_CONFIG` operand | **Excluded, STATIC_CONFIG consumer** (`file_mod_time_tracker` `firewall_ips` watcher constructor). Same packet. |
| `0x3bc9b20` | 1,326 | 0 own-anchor operands; the Chain pointer array `0x6479890` | **Excluded, consumer.** action-wire SendMultiSig struct hash, one of 41. |
| `0x5a6dd30` | 1,200 | 1 CGU GOT slot (`AwsName::fmt` loaded as a `Display` pointer) | **Excluded, consumer.** It formats an AwsName; it defines none of its behaviour. |

The partial rebuilds of the two watchers (601/613 B and 589/595 B) are **not** credited anywhere. Disposal means
they do not enter this component's denominator, not that they match.

The three `base` functions `0x15474d0`, `0x154aa00` and `0x1568d80` are also listed in `dispositions`: owned by
foundation, evidence in RE-001-node115-constants-window-owners.

## Masked-twin scan (completeness probe beyond the anchors)

For each of the 82 windows of at least 24 B, every node FDE of the same size was compared with the window body outside
its RIP-relative `disp32` and `rel32` branch fields. 90 twin pairs are other windows of `D` (the codegen copies of the
Chain and AwsName visitors and decoders). The remaining pairs are generic shapes (`String` drop, `trim`, `Vec` drop,
`&T as Debug`, `expecting` thunks): 457 `foundation`, 56 `action-wire`, 43 `orderbook`, 33 `exchange`, 28 `evm` and 166 more registered in
other components, and 0 unregistered (36 at the previous revision; for each of those the destinations of the masked
fields differed), so none is an unregistered second copy of a constants function (`unregistered_same_destination_twins: []`). The other enums with the body of a Chain decoder
are named in RE-015-node115-chain-awsname-decoders. The 25-B
`0x24202c0` twin was already retired by rule (h) in
[RE-001-node115-foundation-fde-twins](../RE-001-node115-foundation-fde-twins/README.md).

## Limits (not claimed)

- `D` is bounded by the registry, the CGU inventory, the anchor census and the twin probe. A constants function that
  touches no anchor, is inlined into a foreign FDE, and has no same-size masked twin would not appear. The audit finds
  none; it cannot prove there is none.
- `research/progress.json` records the 58 first-party windows (`38` raw-equal + `20` normalized-only) per
  `tests/test_constants_cgu_attribution_115.py`; `records.json` also tracks all 27 dependency-lane windows in `D`
  (`85` total, `65` raw-equal + `20` normalized-only) plus the 2 `foundation`-lane CGU `serde_json` FDEs (`0x1775ee0`,
  `0x1776c20`).
- The masked-twin check compares destinations by address, not by equivalence of the destination functions.
- The count follows the tag rule of `tests/test_constants_cgu_attribution_115.py`: serde code in the constants unit is tagged. Rule 1 of issue #11362 (derived code
  with a first-party visitor inlined belongs to the owner of the type) would drop the tag of two of the 27: the `expecting` function of StaticConfig
  (`0x17785d0`, 25 B, holds "struct StaticConfig") and `deserialize_struct` with that visitor inlined (`0x17771b0`, 3,583 B, loads its vtable).
  The first-party list would then have 60 windows, 40 of them raw-equal. The other 25 name no first-party type.
- Source-level identity (the Rust crates compile to these bytes in one build) is not decided here; see the
  C1/C2 packets and the 40-FDE harness builds.

## Offline build record

`run.sh` runs the audit, its tests and `cargo +1.95.0 test --offline --locked` for `src/global-constants`,
`src/node115-chain-name-codec`, `src/node115-spot-mark-codec` and `src/node115-scheduled-factor`, each with an
empty `CARGO_HOME`. All four `Cargo.lock` files hold 0 `registry+` entries. Output: `offline.log`.

## Reproduce

```sh
p=research/work-items/RE-015-node115-constants-denominator
python3 $p/audit.py                      # recompute, compare with records.json
python3 -m unittest tests.test_constants_denominator_115 -v
bash $p/run.sh > $p/offline.log          # also the empty-CARGO_HOME crate tests
(cd $p && sha256sum -c MANIFEST.sha256)
python3 $p/audit.py --write              # refresh the pins from the live registry (needs the generated catalogue)
```

Requires `capstone` 5.0.x.
