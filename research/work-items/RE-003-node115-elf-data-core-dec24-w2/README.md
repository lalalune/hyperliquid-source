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

5,451 FDEs in 4,466 windows, 392,020 bytes; 136,132 bytes belong to first-party functions.
3,022 of the functions have an exception table.

**55,696 of these bytes are computed link fields, not compiled content**; 336,324 are compiled. The windows have
`relocations: null`, so the catalogue counts both as raw-equal, as it does for the #11364 windows (same `source_kind`).

| Harness (index in w1) | FDEs | Bytes |
|---|---:|---:|
| `RE-002-node115-deps-wave-deployments` (0) | 196 | 11,484 |
| `RE-002-node115-elf-json-struct-readers` (1) | 4 | 136 |
| `RE-001-node115-foundation-small-map-json-wave4` (2) | 40 | 2,272 |
| `RE-010-alt-action-serializers/harness` (3) | 171 | 12,808 |
| `RE-010-i3919-exchange-state-readers/harness` (4) | 679 | 49,232 |
| `RE-008-alt-token-info-decoders/harness` (5) | 391 | 28,928 |
| `RE-001-node115-foundation-l1-map-serde-visitors/harness` (6) | 465 | 35,672 |
| `RE-002-node115-rayon-bridge-jobs` (7) | 199 | 17,672 |
| `RE-002-node115-vendored-p16-json-readers` (8) | 42 | 3,508 |
| `RE-005-node115-vote-msgpack-serializers/third` (10) | 194 | 15,936 |
| `RE-008-alt-state-type-decoders/harness/evm` (11) | 128 | 7,516 |
| `RE-002-node115-alloc-p03-unit-splits` (12) | 146 | 10,560 |
| `RE-001-node115-bytes-visit-seq-perpmeta/harness` (13) | 53 | 3,580 |
| `RE-001-node115-alt-vote-clones` (14) | 10 | 840 |
| `RE-008-alt-state-type-decoders/harness/artifacts` (15) | 38 | 2,260 |
| `RE-002-node115-deps-wave-join-owners` (16) | 73 | 5,332 |
| `RE-008-alt-state-type-decoders/harness/state` (17) | 127 | 9,464 |
| `RE-002-node115-btree-owned-values` (18) | 101 | 8,092 |
| `RE-001-node115-p06-l1map-readers/harness` (19) | 89 | 6,852 |
| `RE-001-node115-state-rmp-readers/harness` (20) | 54 | 4,008 |
| `RE-008-node115-vendored-p02-decoders/harness` (21) | 222 | 15,144 |
| `RE-010-alt-action-deserializers/harness` (22) | 107 | 7,588 |
| `RE-001-node115-state-json-readers/harness` (23) | 65 | 4,880 |
| `RE-008-alt-userdata-reader-p02/harness` (25) | 6 | 444 |
| `RE-008-alt-pair-contexts/harness` (26) | 70 | 5,144 |
| `RE-008-node115-p02-px-level-pairs/harness` (27) | 20 | 1,352 |
| `RE-008-node115-container-instances/harness` (28) | 10 | 736 |
| `RE-001-node115-l1map-hinted-rows/harness` (29) | 37 | 3,108 |
| `RE-002-node115-contract-address-overlay-reader/harness` (30) | 5 | 300 |
| `RE-001-i3928-heartbeat-jailing-config-decode/harness` (31) | 3 | 172 |
| `RE-007-node115-serde-field-visitors-2/harness` (32) | 25 | 500 |
| `RE-002-node115-deps-wave-tasks` (33) | 36 | 2,020 |
| `RE-001-node115-foundation-p07-seqmap-rmp-readers/harness` (34) | 15 | 1,260 |
| `RE-008-node115-serde-json-newtype-variant/harness` (35) | 69 | 5,040 |
| `RE-010-node115-signature-tracker-json/harness` (36) | 14 | 920 |
| `RE-001-node115-vendored-p05-json-access/harness` (37) | 95 | 6,696 |
| `RE-005-i3912-indexmap-clones/harness` (39) | 91 | 7,408 |
| `RE-001-node115-alloc-l1map-set-clone-subtree/probe` (40) | 38 | 2,716 |
| `RE-002-node115-vendored-p05-content-rows` (41) | 33 | 2,328 |
| `RE-002-node115-trading-state-encoders/harness` (42) | 1,174 | 79,012 |
| `RE-002-node115-vendored-p20-rmp-containers` (43) | 47 | 4,124 |
| `RE-001-node115-state-type-drop-glue/harness` (44) | 57 | 4,316 |
| `RE-015-node115-info-api-identity-batch-11/harness` (45) | 12 | 660 |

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
