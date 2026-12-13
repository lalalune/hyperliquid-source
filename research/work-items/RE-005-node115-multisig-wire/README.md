# RE-005 · Multisig wire modes and nested signing bodies

Target Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `043140db1f03cf49f10d462436a5f385ad28abb3`. This packet addresses
the missing connection between compact multisig records, the binary map
used for outer recovery and the payload supplied to inner recovery.

## Observations

The [Action dispatch table](../RE-010-action-serialize-tag-dispatch-115/arms.tsv)
selects 0x2d45780 for arm 52 at 0x2bd0a67. The writer calls 0x285f320 for
the chain ID, 0x2272fc0 for the signature sequence and 0x2bce570 again
at 0x2d45a3a for the embedded child. Its sibling at 0x3c27290 handles
the other serializer. The normal record after the native tag has the
signature vector at 0, the child pointer at 24, two addresses at 32 and
52 and the little-endian chain ID at 72. Each signature occupies 72
bytes including seven bytes of padding. Changing container mode affects
the outer record, signature structs, payload record and embedded child.
The child is a MessagePack value with no binary length prefix.

[wrappers.py](wrappers.py) follows the
[signing instruction model](../RE-005-node115-action-signing/verify.py)
and regenerates [wrappers.tsv](wrappers.tsv). Inputs reuse the
[named actions](../RE-005-node115-action-named-wire/probes.py),
[scalar fields](../RE-005-node115-l1-action-bodies/bodies.py),
[orders](../RE-005-node115-order-signing/orders.py) and
[validator records](../RE-005-node115-validator-wire/validators.py).
Every child index appears. The EvmRawTx cases independently vary counts
0, 1, 10, 11, 15 and 16 against absent or present vault and expiry.
All 115 wrappers have four wire samples, each compared to an independent
child writer call. The hex flag matters for the EVM byte strings at
indices 8 and 75.

For each wrapper the 0x36c2050 call goes through the outer SendMultiSig
arm. The first Keccak input starts with a three-entry map header and
the named binary fields following the type entry. The suffix has nonce
0x0123456789abcdef in big-endian order, vault flag and optional address,
then optional zero and big-endian expiry 123. Flags 2 and 8 select
vault and expiry. The outer digest column records the 0x1536a90 input.
The child digest comes from a separate 0x36c3180 call with no vault or
expiry and the two payload addresses, bytes 21–40 then 41–60. Both use
selector 3. The curve boundary supplies a synthetic recovered address.
There are no signing keys, network calls or captured process executions.

## Rust checks and limits

`src/action-wire/src/user/{named,msgpack,signed}.rs` and `user.rs` expose
`DecodedMultiSig` separately from the named binary `MultiSigEnvelope`.
The former preserves the child and decodes the signature list. Its
`signing_body` converts a typed child to a named binary map before
reconstructing the wrapper. `SignedAction::recover_signer` applies that
conversion before calling recovery. The [precheck packet](../RE-005-node115-action-multisig/README.md)
establishes the separate account and threshold checks. A count above ten
is representable on the wire. Admission can still reject it.

`tests/multisig_wire.rs` checks all 460 wire records, 115 outer and 115
inner digests. At this step 420 conversions covering 82 child indices
reached the expected recovery digest. For the remaining nine unmodeled
child schemas and a nested multisig the conversion returned no body and
the test observed no curve call. This count describes the implementation
at the time of this packet. `tests/signed_envelopes.rs` also checks the
new direct wrapper route on the earlier envelope corpus. Controls cover
mixed compact and named children, short EVM scratch space, bad sequence
counts, proper prefixes and trailing bytes. These checks do not establish
native malformed-input acceptance, execution permissions or linked identity.

Run from the repository root. Use `--write` only to replace the retained
table. See [validation.txt](validation.txt) for offline results.

```sh
python3 -B research/work-items/RE-005-node115-multisig-wire/wrappers.py
cargo test --offline --locked --manifest-path src/action-wire/Cargo.toml
cargo clippy --offline --locked --manifest-path src/action-wire/Cargo.toml --all-targets -- -D warnings
```
