# node115 four-field signed-action encoder

This crate implements the RE-005 action-wire signed-action body at virtual address
`0x2406120` in the target-bound packet
`research/work-items/RE-015-signed-action-rmp-encoders-115`, which supplies its
digest-bound byte evidence. The target is node
#115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The body writes a map/array header, the supplied action variant, a minimally
encoded hexadecimal `signatureChainId`, the selected `hyperliquidChain`, and
the `wei`/`nonce` unsigned fields. Map mode writes the supplied tag key and
field names; array mode omits them. The evidence packet infers the action name
as `CDeposit/CWithdraw`; the API stays address-oriented and accepts its tag and
variant strings from the caller.

Run `cargo test --manifest-path src/node115-signed-action-four-field/Cargo.toml`
from the repository root. Tests compare complete output bytes for target packet
cases 0, 25 and 300 (including the caller's existing prefix). Case 300 exercises
the 32-byte variant at the MessagePack str8 boundary. The target output hashes
are `66e40da6e6d47af0308678a7983947843f1dba6dd6c8714c7b1a4f7e26266cff`
(case 0), `a3907d5dcd9583e867943d84037558416722f0c023621d4803e78026360975d8`
(case 25), and `0631a23b4c33f63895fe071783dcb786c89b69d3909c75ba2cb4a600991cb098`
(case 300).

For a nested native action record, `FourFieldAction::from_record` binds
`cWithdraw` and `cDeposit` to their actual wire names and fields.
`encode_string_record` handles `convertToMultiSigUser` and
`usdClassTransfer` with a supplied snapshot for the referenced bytes.
Both start at the in-memory action word. See the
[wei dispatch](../../research/work-items/RE-005-node115-delayed-action-wire/wei-record-dispatch/README.md)
and [string bodies](../../research/work-items/RE-005-node115-delayed-action-wire/string-record-bodies/README.md)
for exact spans, validation limits and replay. The crate covers successful
writes in three bodies and excludes hashing, signing and native error handling.
