# RE-010 #3912 · DEF-08 Action-Wire EIP-712 & Error-Template Entrypoint Bindings

Target binary: Linux x86-64 `artifacts/node/115/hl-node` (105,896,032 bytes), SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All verification is static and offline; the captured node binary is never executed.

## Scope (DEF-08 closure addendum)

The RE-001 independent review (`RE-001-node115-progress-review-2026-12-11`) flagged that an
earlier draft of `RE-010-node115-action-wire-closure` misattributed two library helpers as
first-party `action-wire` entrypoints (`0x44e5db0` as EIP-712 signing digest and `0x1680500`
as error template decoder).

This packet explicitly separates the 3 library helpers from the **52 verified first-party
node #115 `action-wire` entrypoints** and proves the exact call-graph edges directly against
`.eh_frame`, `.rela.dyn`, and `.text`:

### Library helpers (explicitly excluded from first-party `action-wire`)

| Name | FDE | Bytes | Attribution |
| --- | --- | ---: | --- |
| `alloc_slice_concat` | `0x44e5db0..0x44e5f3d` | 397 | `rust-alloc` (`<[V] as Concat>::concat`) |
| `core_fmt_write` | `0x1680500..0x16806c0` | 448 | `rust-core` (`core::fmt::write`, GOT `0x64df6f0`) |
| `ethers_eip712_domain_separator` | `0x169e950..0x169f713` | 3,523 | `vendored-crates` (`EIP712Domain::separator`) |

### Verified first-party `#115` `action-wire` entrypoints (52 FDEs, 74,109 B)

1. **38 user-signed EIP-712 digest wrappers** (`action-wire-signing-digest-115/actions.tsv`):
   every wrapper VA is verified as an exact `.eh_frame` FDE start, issues an indirect call
   through a relocated slot in `0x64ea840..0x64eab28` (`.rela.dyn`), invokes `0x169e950`
   (`EIP712Domain::separator`), and is strictly disjoint from library helpers.
2. **7 L1 / MultiSig signing & struct-hash entrypoints**:
   `0x36aadf0` (direct signer entry), `0x421bb70` (inner signer entry), `0x3d38530` (outer
   signer entry), `0x14ceb60` (L1 agent struct hash), `0x3bc9b20` (`SendMultiSig` struct hash),
   `0x3bca050` (`SendMultiSig` type hash), `0x4303490` (typed signing error).
3. **5 error Display / template-formatter entrypoints** with verified GOT call chain:
   - `0x25f77a0`, `0x46de430`, `0x4e4c690` (3 `ActionError` reply converters) -> GOT `0x64e28a0` -> `0x46ef710` (`UserError::fmt`, 14,879 B, 418-tag Display formatter) and GOT `0x64e5fa8` -> `0x46f3210` (`public_error_code_lookup`).
   - `0x46ef710` (`UserError::fmt`) -> GOT `0x64df6f0` -> `0x1680500` (`core::fmt::write`).
4. **2 core 92-variant action wire dispatchers**:
   `0x36c3180` (method dispatcher, 8,648 B) and `0x2bce570` (serializer, 10,613 B).

## Reproduction and negative controls

```sh
python3 research/work-items/RE-010-i3912-action-wire-entrypoint-bindings/verify.py
python3 -O -m unittest -v tests/test_action_wire_i3912_entrypoint_bindings_115.py
(cd research/work-items/RE-010-i3912-action-wire-entrypoint-bindings && sha256sum -c MANIFEST.sha256)
```

Negative controls reject wrong target digests, mid-FDE shifted VAs, library-helper
misattribution (`0x44e5db0` / `0x1680500`), and corrupted GOT `0x64df6f0` edges.

## Evidence

Change types: non-ui

Test results: See `offline.log` for full verifier, `unittest -O`, and `MANIFEST.sha256` logs.
