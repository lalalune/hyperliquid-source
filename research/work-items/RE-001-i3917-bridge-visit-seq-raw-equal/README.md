# RE-001 · Node 115 `bridge` `UserAndUsd` / `DestinationAndUsd` `visit_seq` relocation placements (6 FDEs -> raw-equal)

- **Issue**: 3917 (`bridge`)
- **Target**: Linux x86-64 `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Execution boundary**: static ELF reads and relocation placement only. No captured binary executed. No byte transplantation.
- **Gate status**: upgrades 6 existing bridge windows (`2,154 B`, 3 ThinLTO CGU copies each of `UserAndUsd` and `DestinationAndUsd` serde `visit_seq`, unlinked bodies from `RE-001-node115-first-party-ws-thinlto-wave1-census`) from relocation-qualified (`1,942 B` raw-equal) to **6/6 raw-equal (`relocations: null`)**. No new extent. The `identity` gate stays `false`.

## Observations (placed fields, 9 per window, all addend -4)

Relocation roles come from the rebuilt harness object `.rela.text` (`rustc 1.95.0`, `serde_core 1.0.229`):

| Offset | Type | Role | Destination rule | Candidates |
| ---: | --- | --- | --- | ---: |
| 40, 314 | PC32 | `&&str` `Expected` data (`"struct X with 2 elements"`) | **candidate-constrained**: `.rela.dyn` RELATIVE slots whose addend is the anchor string and whose length word equals its length; exactly one reproduces the field | 5 |
| 47, 321 | PC32 | `<&str as Expected>` vtable | nearest vtable below the chosen `&str` slot; vtables enumerated as RELATIVE slots naming registry window `<&str as Expected>::fmt` (`0x5c4f180`) with size/align words 16/8 | 47 |
| 54, 337 | PLT32 | `serde_core::de::Error::invalid_length` | nearest registry `invalid_length` window (h`a8567e…`) below the caller | all registry copies |
| 106 | PLT32 | element deserialize (`User`) | the 3 raw-equal registry `Visitor::visit_u8` copies whose `Expected` vtable `fmt` slot names a raw-equal `Visitor::expecting(tuple struct User)` window; selected by CGU ordinal of the caller | 3 |
| 349 | PC32 | panic `Location` `value.rs:1096:17` | **candidate-constrained**: RELATIVE slots naming the unique `serde_core/src/de/value.rs` string with len 64, line 1096, col 17 (`self.count += 1` in `SeqDeserializer`, from serde_core 1.0.229 source) | 6 |
| 355 | GOTPCREL | `core::num::overflow_panic::add` | unique `.got` RELATIVE slot whose addend is that registry window (`0x1681da0`, slot `0x64df520`) | 1 |

## Inferences and limits

- Two fields per window (`&str` slot, `Location`) are chosen by candidate-constrained matching, not by a placement rule: the candidate set is enumerated without reading the window, but the selection among 5 or 6 members uses the target field. They are reported as such; every alternative member fails (678 alternative-candidate controls in total).
- The other 7 fields per window follow derivation rules that do not read the bridge window. The `visit_u8` rule reads the displacement of a *different*, already raw-equal window (witness use, as in batches 2 and 3).
- The harness relocation for offset 106 names `User::deserialize`; in node 115 the call lands on a `serde_core` `visit_u8`-shaped copy bound to the `Expected` vtable of `User`. The type binding is observed; why the code was folded this way is not established.
- The harness GOT symbol is the legacy `panic_const_add_overflow`; the registry labels the slot target `core::num::overflow_panic::add` (v0). The equivalence rests on the unique GOT slot, not on the name.
- Remaining relocation-qualified bridge windows after this packet: 16 (Fam34 enum serializers x5, `BridgeEthDeposit` x2, `BridgeEthIdA` x3, `Bridge2` serializer x2, ABI encoders x4). Unmatched bridge FDEs (business logic, validator set, nonce storage, signature verification) are not measured here.

## Negative controls

- `+8` destination shift fails for 54/54 fields; every alternative candidate fails (678); byte-0 flip fails 6/6; zeroing placed fields reproduces the unlinked compiler body 6/6.

## Reproduce

```bash
(cd research/work-items/RE-001-i3917-bridge-visit-seq-raw-equal && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-001-i3917-bridge-visit-seq-raw-equal/rebuild.py --check
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v tests/test_bridge_i3917_visit_seq_raw_equal_115.py
```
