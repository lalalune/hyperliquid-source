# Action wire and signing for node #115

The target is Linux x86-64 `hl-node` #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Signing and recovery

`user::SignedAction` reads and writes a [full signed envelope](../../research/work-items/RE-005-node115-signed-envelope/README.md)
or a batch in map or array mode. It keeps the embedded action bytes.
Use `recover_named_signer` and `recover_named_batch` on named binary
signing bodies. The [batch recovery loop](../../research/work-items/RE-010-node115-action-recovery-collector/README.md)
preserves individual errors and continues in order. `SignedAction::signing_body` converts a typed array or map into
the binary signing map. Select the data mode explicitly and provide scratch
space for hex EVM data. Unsupported schemas return `None`. Use
`SignedAction::recover_signer` to convert and recover in one call.
For [multisig wrappers](../../research/work-items/RE-005-node115-multisig-wire/README.md)
`DecodedMultiSig::decode` preserves the child as received and decodes
the signature list. Its `signing_body` converts the child before
reconstructing the outer map. This step does not check account state.

`user::NamedAction::parse` accepts a complete binary-mode named action
map and selects the signing route for both direct and multisig recovery.
The [signer entry comparison](../../research/work-items/RE-010-node115-action-signer-entry/README.md)
checks 98 direct, inner and outer triples against node #115, including
curve failures and unsupported recovery IDs.
The [SendMultiSig structure hash](../../research/work-items/RE-010-node115-action-struct-hash/README.md)
and the shared field encoder match under separate build settings.
The [inner tuple writer](../../research/work-items/RE-010-node115-action-inner-writer/README.md)
probes show which bytes survive a failure at each element.
The [named wire corpus](../../research/work-items/RE-005-node115-action-named-wire/README.md)
covers all 92 actions and the two nested VoteGlobal selector tables.
All 92 action indices have canonical signing-body conversion. For
[global votes](../../research/work-items/RE-005-node115-global-votes/README.md)
use `user::nested::global::GlobalVote`. Its variants preserve the wire
key, including case and nested DD labels. Execution validation and
authorization are separate.

- `user::L1Action` covers [39 scalar actions](../../research/work-items/RE-005-node115-l1-action-bodies/README.md).
  Both array and map inputs use the named map for standalone and multisig
  digests. `user::EvmRawTx` handles binary data and the hex wire form.
- `user::orders::OrderAction` reads and writes [orders, cancellations,
  modifications, TWAP and trailing stops](../../research/work-items/RE-005-node115-order-signing/README.md).
  Use `Quantity::from_atoms` for prices and sizes scaled by 100,000,000.
  The signing digest uses a named map even for compact input.
- `user::nested::NestedAction` covers [validator and bridge votes, vault
  lists and tagged records](../../research/work-items/RE-005-node115-validator-wire/README.md).
  A validator registration contains two differently encoded signatures.
  The voteJail timestamp stays in its serialized text form.
  [Liquidation requests, validator registration, profile changes and
  price updates](../../research/work-items/RE-005-node115-reference-actions/README.md)
  distinguish absent values from empty price strings and asset lists.
  [Spot deployment](../../research/work-items/RE-005-node115-spot-deploy/README.md)
  covers 16 operations, including user genesis and token annotations.
  [Outcome deployment and validator L1 votes](../../research/work-items/RE-005-node115-outcome-wire/README.md)
  share 13 operations, including template roles and settlements.
  [Perpetual deployment](../../research/work-items/RE-005-node115-perp-wire/README.md)
  covers 18 selectors and the nested Star permissions and operations.
- `variants` maps 92 action tags. `SigningRoute::for_tag` selects the standalone or
  multisig payload path. The below-base alias selects index 20. Unknown high
  tags return `None`.
- `user::UserSignedAction` encodes the 20 paired user actions as MessagePack,
  builds their typed digests and checks chain, vault, nonce and expiry before
  recovery. Use `None` for a standalone digest or supply `MultiSigPayload`.
  `signature_chain_id_le` uses native little-endian scalar order. Low-level
  `eip712` helpers take the big-endian word. The general
  [domain separator](../../research/work-items/RE-005-node115-domain-separator/README.md)
  in `eip712::Eip712Domain` preserves the difference between absent and
  empty fields. User and Exchange actions still use their fixed domains.
  The [typed readers](../../research/work-items/RE-005-node115-action-user-wire/README.md)
  accept the canonical array and map forms. Use `decode_binary` for
  borrowed binary data or `decode_hex` with scratch space for EVM data.
- `ActionContext::recover_l1_signer` accepts a complete named MessagePack
  action. For a payload, pass the tuple from `MultiSigPayload::encode_l1`.
  `AgentSendAsset` checks its own nonce on the standalone route.
  `MultiSigEnvelope` encodes the signature list and nested payload before
  hashing the outer SendMultiSig record.
- Native signatures have two 32-byte little-endian scalars followed by the
  recovery byte. Supply a `recover::Secp256k1` implementation for verification.
  For a named MultiSig action, `verify_multi_sig` verifies the outer
  signature and the distinct inner signers against a supplied
  `MultiSigState` snapshot. The [precheck evidence](../../research/work-items/RE-005-node115-action-multisig/README.md)
  covers both #115 callers, error order, duplicates and the ten-signature limit.

## Replay, delay and errors

`rmp_signable::DelayedActionRecord` reads and writes the
[six-field envelope](../../research/work-items/RE-005-node115-delayed-action-wire/README.md)
in map and array modes. The transaction ID contains height and transaction
index. The embedded action is a borrowed MessagePack value. Supply it in
the intended mode when encoding. The broadcaster carries either an address
or a 32-byte EVM value.

`replay::ReplayAdmission` uses the selected `nonce_set::NonceRing` and the
window address. Expired actions consume an admitted nonce and add a saturating
weight charge. `ActionWeight` and `delay` operate on the inspected native
record fields. `delay::DelayConfig::seconds` computes the unscaled delay
or the specific priority or length error. `scaled_seconds` applies the
caller’s optional floor, error fallback and multiplier. Resolve nested
actions separately. The library never follows
a pointer supplied in a byte buffer.

`error_display` exposes all 418 texts and the 97 argument descriptors.
`render_record` handles inline fields. `render_record_with` accepts a
resolver for separately captured byte arrays and strings. The
[550 display cases](../../research/work-items/RE-005-node115-action-error-arguments/README.md)
include every top-level tag. All 37 [Ethereum error selectors](../../research/work-items/RE-005-node115-action-eth-display/README.md)
have writer examples. Use `render_record_with_display` for a captured
external object's formatted text. Template decoding requires a
terminator and the exact argument count.

See [signing and replay evidence](../../research/work-items/RE-005-node115-action-signing/README.md)
and [delay comparisons](../../research/work-items/RE-010-node115-action-delay-bindings/README.md)
with [timing cases](../../research/work-items/RE-010-node115-action-delay-seconds/README.md).
The [weight comparisons](../../research/work-items/RE-010-node115-action-weight-dispatch/README.md)
resolve the earlier two extent differences. Native parser acceptance beyond
canonical writer outputs, live account lookups and whole-component byte
identity remain open.

```sh
cargo test --offline --locked --manifest-path src/action-wire/Cargo.toml
```
