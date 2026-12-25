# RE-003 #3929 · Unwind records of registered functions, from offline builds

- **Component**: whole-ELF data coverage (`.eh_frame`). Every window has the owner of its function's `.text` window
- **Target**: Linux x86-64 `hl-node` #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Question**: which `.eh_frame` records of registered functions, not yet covered by the
  [unwind data windows](../RE-002-node115-unwind-data-windows/README.md) of #11364, do the builds of
  [packet w1](../RE-003-node115-elf-data-core-dec24-w1/README.md) give?
- **Toolchain**: rustc/cargo 1.95.0 (59807616e 2026-04-14), `--target x86_64-unknown-linux-gnu`; profile of each harness
- **Static only**: the node is parsed. Harness crates are compiled, never linked or run.
- **Claim status**: observation. No `.text` credit and no acceptance gate is requested.

## Result

1,734 FDEs in 1,279 windows, 140,700 bytes; 55,648 bytes belong to first-party functions.
1,442 of the functions have an exception table.

**19,640 of these bytes are computed link fields, not compiled content**; 121,060 are compiled. The windows have
`relocations: null`, so the catalogue counts both as raw-equal, as it does for the #11364 windows (same `source_kind`).

| Harness (index in w1) | FDEs | Bytes |
|---|---:|---:|
| `RE-010-alt-action-serializers/harness` (3) | 17 | 1,296 |
| `RE-008-alt-token-info-decoders/harness` (5) | 103 | 7,248 |
| `RE-001-node115-bytes-visit-seq-perpmeta/harness` (13) | 14 | 1,044 |
| `RE-008-alt-state-type-decoders/harness/state` (17) | 1 | 80 |
| `RE-001-node115-state-rmp-readers/harness` (20) | 13 | 980 |
| `RE-010-alt-action-deserializers/harness` (22) | 1 | 320 |
| `RE-008-alt-userdata-reader-p02/harness` (25) | 6 | 444 |
| `RE-008-node115-p02-px-level-pairs/harness` (27) | 11 | 732 |
| `RE-008-node115-container-instances/harness` (28) | 10 | 736 |
| `RE-001-node115-l1map-hinted-rows/harness` (29) | 37 | 3,108 |
| `RE-002-node115-contract-address-overlay-reader/harness` (30) | 1 | 84 |
| `RE-001-i3928-heartbeat-jailing-config-decode/harness` (31) | 3 | 172 |
| `RE-008-node115-serde-json-newtype-variant/harness` (35) | 2 | 184 |
| `RE-015-node115-info-api-identity-batch-11/harness` (45) | 10 | 596 |
| `RE-002-node115-serde-family-b/harness 16@second,content` (46) | 480 | 37,616 |
| `RE-010-alt-action-serializers/harness 3@separate-unit,inline-maps` (47) | 51 | 8,824 |
| `RE-002-node115-serde-family-b/harness 16@rmp,content` (48) | 70 | 5,528 |
| `RE-010-alt-action-serializers/harness 7@inline-maps` (49) | 88 | 8,784 |
| `RE-002-node115-elf-json-struct-readers -@second` (50) | 23 | 1,932 |
| `RE-002-node115-deps-wave-alloy-serde 8@pack-slice,pack-read,json-str,json-slice,json-value,encode,wrapped` (51) | 24 | 1,680 |
| `RE-002-node115-deps-wave-tasks 1@blocks` (52) | 48 | 2,852 |
| `RE-010-alt-action-serializers/harness 4@inline-maps` (53) | 45 | 3,416 |
| `RE-010-alt-trading-state-json-decoders/harness -@alt_trading_json_decode/second` (54) | 8 | 672 |
| `RE-002-node115-serde-family-b/harness 16@json,content` (55) | 12 | 976 |
| `RE-010-alt-action-serializers/harness 4@separate-unit` (56) | 21 | 1,488 |
| `RE-010-i3919-exchange-state-readers/harness 10@no-default,rmp,json,book,exchange,fam_a_decode/sizes,walk-lo` (57) | 91 | 7,524 |
| `RE-010-i3919-exchange-state-readers/harness 16@no-default,rmp,json,book,exchange,fam_a_decode/sizes,second,walk-hi` (58) | 82 | 6,564 |
| `RE-008-alt-state-type-decoders/harness/state -@json,vote-rows` (59) | 20 | 1,588 |
| `RE-008-alt-state-type-decoders/harness/state -@full` (60) | 8 | 672 |
| `RE-008-alt-state-type-decoders/harness/state -@json,io-drop-value` (61) | 7 | 616 |
| `RE-002-node115-deps-wave-tasks 1@tokio=2` (62) | 141 | 10,476 |
| `RE-010-i3919-exchange-state-readers/harness 3@no-default,rmp,book,exchange,fam_a_decode/sizes,walk-hi,plain` (63) | 70 | 5,476 |
| `RE-001-node115-foundation-small-map-json-wave4 4@drop_by_reference` (64) | 37 | 2,812 |
| `RE-002-node115-deps-wave-tasks 1@blocks,tokio=16` (65) | 34 | 3,032 |
| `RE-010-node115-signature-tracker-json/harness -@second` (66) | 30 | 2,392 |
| `RE-010-alt-action-deserializers/harness 4` (67) | 31 | 2,220 |
| `RE-010-i3919-exchange-state-readers/harness 6@no-default,rmp,json,book,exchange,fam_a_decode/sizes,walk-lo,plain` (68) | 36 | 2,728 |
| `RE-002-node115-vendored-p16-json-readers -@second` (69) | 9 | 692 |
| `RE-010-alt-action-serializers/harness 6` (71) | 5 | 384 |
| `RE-010-alt-action-deserializers/harness 5` (72) | 16 | 1,240 |
| `RE-001-node115-foundation-p07-seqmap-rmp-readers/harness -@value-drops` (73) | 8 | 672 |
| `RE-002-node115-alloc-p03-unit-splits 2` (74) | 10 | 820 |

A record that several harnesses give is counted once, for the first. [summary.json](summary.json) has the bytes per owner.

## Method

[frames.py](frames.py) reads the objects that w1's `rebuild.py` keeps after two equal clean builds with an empty
`CARGO_HOME`; their digests must be those in w1's `builds.tsv`. No `Cargo.lock` has a `registry+` entry.

A compiled function is bound to a registered window by its code only: same extent, equal bytes outside relocation
fields (at least eight), only psABI relaxations, and every direct `E8`/`E9` field of the node reaching an FDE start, the
PLT or the function itself. Its record is used if the whole unwind record equals the node's: range, frame program with
padding, CIE, personality, and exception table with its type entries. Records that differ, also in padding only, are left out.

The FDE keeps its compiled bytes. Three PC-relative fields, zero in the object, are computed for the place P of the field:

| Field | Value | Address used |
|---|---|---|
| CIE pointer (+4) | P - C | the only node CIE with the content and personality of the compiled CIE |
| pc_begin (+8) | S - P | start of the registered `.text` window |
| LSDA pointer (+17) | L - P | exception table in the node's FDE |

The FDE's own place and L are read from the node, so the LSDA pointer only repeats the node. It is used only if the
compiled table equals the table at L.

[elf-layout-data w3](../RE-002-i11364-elf-layout-data-w3-unwind-rebuilds/README.md) registers the records of every harness in its
default build. Records that it or another shard has are dropped here, so most of these come from builds with other features or
codegen units.

## Limits

- Several functions can have the same code and record. The bytes are right for each, but the binding does not tell which
  source instance the node had.
- The order of the FDEs in `.eh_frame` is taken from the node, not predicted from a link.
- Records of first-party storage and transport functions are left to the packets of those components.

## Reproduce

```sh
p=research/work-items/RE-003-node115-elf-data-core-dec24-w2
python3 -B $p/verify.py --self-test            # no compiler needed
python3 -B $p/verify.py --self-test --rebuild  # builds every harness twice
python3 -m unittest tests.test_elf_data_core_dec24_w2_115 -v
```

[offline.log](offline.log) has the output of `frames.py` and of `verify.py --self-test --built`, which compares every record
with those results without compiling again.
