# RE-001 node 115: foundation-registered serializers of assets, staking and abci types, moved to their owners (issue 3906)

- Lead review of the foundation windows registered since 2026-12-19. Target: `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data, never executed.
- Claim: 7 windows (6,702 B) were registered as first-party `foundation` but are derived `Serialize` bodies of types
  that the owner table gives to another component with basis `reviewed`
  (`RE-001-node115-function-owners/type-owners.tsv`): six `Aqav2TokenInfo` writers (rmp `0x2928fd0`, `0x3c45ec0`,
  `0x5a2aa20`, 1,043 B each; pretty JSON `0x2928940`, `0x3c462e0`, `0x5a2ae40`, 968 B each) go to `assets`, and the
  `EpochValues` pretty JSON writer `0x3be6b90` (669 B) goes to `staking`. Only the component field changed; ids,
  extents, sources, relocations and the raw-equal status are untouched. A second round moves the four 573-byte
  writers `0x275f8b0`, `0x275faf0`, `0x4214bd0`, `0x4214e10` (labelled `Serialize for HardforkHashTracker`) to `abci`
  by their callers (below): 11 windows, 8,994 B in all. The moves are appended to
  `RE-001-node115-function-owners/moved-windows.tsv`.

## Evidence

- Observation ([verify.py](verify.py), [review.tsv](review.tsv), [offline.log](offline.log)): each body loads its
  type's keys. The JSON writers lea-load `tes`, `trs`, `tea`, `erc`, `ie` and `ts` from the merged key string
  `testrsteaerciewotsh...`; the rmp writers lea-load `erc`, `ie` and `ts` and store `te`/`tr` as 16-bit
  immediates (rmp writes these short keys inline). `wo` and `h` are written through callees and are not checked.
  The `EpochValues` writer lea-loads `initial_round` and `round_to_val`. The test also checks that the
  `Aqav2TokenInfo` JSON body does not load `initial_round` (negative control).
- Observation: the key list of `Aqav2TokenInfo` (`tes trs tea erc ie wo ts h`) and the type names come from the
  packets that registered these windows (RE-002-i3929-p12-aqav2-record-rmp and -json, RE-002-node115-vendored-p16-epoch-values).
- Inference: the owner of a derived serializer is the owner of the type it serializes. type-owners.tsv gives
  `Aqav2TokenInfo` to `assets` (reviewed; its decoders and Expected strings are registered there) and `EpochValues`
  to `staking` (reviewed).

- Observation (second round, `check=callers` rows): each of the four 573-byte writers has exactly one direct
  caller, a dependency-tagged serde_json `SerializeStruct::serialize_field` monomorph (`0x282ccc0`, `0x282c930`,
  `0x43082b0`, `0x43081e0`), and each of those has exactly one caller, a registered abci `HashSignatureTracker`
  serializer (`0x275ef30`, `0x275f360`, `0x42146b0`, `0x42148b0`); the field helper loads key `h`. Edges: call and
  jump targets of the RE-001-node115-fde-component-ownership decoder.
- Inference: these writers serialize the value of an abci type field and are reachable only from abci, so they are
  abci code whether or not that field type is `HardforkHashTracker`. The bodies load only short merged keys, so this
  packet does not confirm the type name in their label.

## Left in foundation, and why

- `0x29299e0`, `0x3c47140`, `0x5a2bd40` (334 B each): the `Aqav2TokenInfo` `h` row writer. The row type is not
  named (keys `s r i a`), so no owner is established. Lead: assets.
- `0x27c4560`: `SmallMap::visit_map` for a `ReferenceOracle` map. `SmallMap` is a `base` generic, so it stays
  under the base-type rule used for `L1Map` monomorphs.

## Limits

- The register scripts of the source packets still write `component: foundation`; re-running them would undo the move.
- This is a label-driven review: only windows whose label names a type are found.

## Reproduce

```sh
python3 research/work-items/RE-001-node115-foundation-misowned-serializers/verify.py   (review.tsv; --apply moves)
python3 tools/run_tests.py --only tests/test_foundation_misowned_serializers_115.py
```
