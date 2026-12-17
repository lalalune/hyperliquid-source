# RE-010 Node #115 `action-wire` Behavioral Emulation Closure

- **Target binary:** `artifacts/node/115/hl-node`
- **Target SHA-256:** `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Component:** `action-wire` (Issue #3912)
- **Interpreter:** `tools/x86_115.py` (offline x86-64 ELF byte interpreter; the captured binary is never executed)

## Purpose (Closes Dec 11 `behavior` Review Objections)

The December 11 review rated `action-wire` `behavior` `partially_supported` because early `src/action-wire` tests lacked target-grounded differential vectors for EIP-712 domain/signing digests, `connection_id` hashes, 92-variant action dispatch/serialization, 418-tag error display, and error-precedence / envelope-folding guards.

This packet emulates **9 core `#115` `action-wire` FDEs** live via `tools/x86_115.py` (including real `#115` Keccak-256 machine code at `0x5cda910`, `0x5cdad40`, and `keccak_f1600`) producing **772 differential vectors** in `vectors.tsv`, and replays all **772/772** vectors directly against `src/action-wire` in `src/action-wire/tests/behavior_emulation_115.rs`:

| Suite | `#115` FDE | Vectors | Verified Semantics |
| --- | --- | ---: | --- |
| `error_display` | `0x46ef710..0x46f312f` | 418 | All 418 error tags (`337` literals + `81` `core::fmt::Arguments` templates, incl. tag `82` `0x80` long-literal opcode) vs `error_display::known_wire_error_text` |
| `standalone_route` | `0x36c2050..0x36c2f99` | 96 | All 92 action tags (`0x86..=0xe1`) + 4 VoteGlobal niche tags (`< 0x86`) vs `SigningRoute::for_tag(tag, false)` |
| `standalone_edge` | `0x36c2050..0x36c2f99` | 3 | `AgentSendAsset` (idx `81`) nonce mismatch -> tag `96` + byte `0`, child `None` -> direct fallback `0x36aadf0`, child error tag `147` + exact `110`-byte payload copy |
| `multisig_route` | `0x36c3180..0x36c5348` | 96 | All 92 action tags + 4 niche tags -> exact 20 `has_typed_payload_check` indices vs 72 direct fallback indices (incl. idx `52` `MultiSig` & idx `81` direct) |
| `serializer_wire` | `0x2bce570..0x2bd0ee5` | 96 | All 92 action tags + 4 niche tags -> exact `("Action", variant_name, "type", wire_name)` tuple vs `variants::variant_by_tag` |
| `rmp_conn_id` | `0x36aa9a0..0x36aade6` | 16 | All 4 `(vault, expires)` combinations × all 4 chains (`"a"` Mainnet vs `"b"` otherwise) × boundary nonces, running real `#115` Keccak-256 vs `rmp_signable::connection_id` |
| `eip712_domain` | `0x169e950..0x169f713` | 24 | `Exchange`, `HyperliquidSignTransaction`, single-field masks, full 5-field mask, and empty-vs-absent fields, running real `#115` Keccak-256 + ethabi encoder vs `eip712::Eip712Domain::separator` |
| `vault_transfer_fold` | `0x283c6b0..0x283c768` | 8 | `0x1a2` -> `0x0e` vs error tags -> `0x0f` + exact `0x70`-byte payload copy + verified `Location` `0x643bb20` vs `rmp_signable::fold_action_result` |
| `withdraw3_fold` | `0x246cd10..0x246cdc8` | 8 | `0x1a2` -> `0x0e` vs error tags -> `0x0f` + exact `0x70`-byte payload copy + verified `Location` `0x64304d8` vs `rmp_signable::fold_action_result` |
| `user_outcome_guard` | `0x283b5b0..0x283bf9d` | 7 | All 7 refusing `(enabled, paused, is_vault)` combinations proving exact `#115` error precedence `0x92` (146) > `0x193/7` (403) > `0x15` (21) vs `rmp_signable::check_user_outcome_entry` |
| **Total** | **9 FDEs** | **772** | **100% differential agreement** |

## Reproduce & Verify

```sh
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-010-node115-action-wire-behavior-emulation/emulate.py
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests.test_action_wire_behavior_emulation_115 -v
CARGO_HOME=$(mktemp -d) cargo +1.95.0 test --offline --locked --manifest-path src/action-wire/Cargo.toml
(cd research/work-items/RE-010-node115-action-wire-behavior-emulation && sha256sum -c MANIFEST.sha256)
```
