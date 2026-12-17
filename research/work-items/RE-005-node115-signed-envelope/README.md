# RE-005 · Signed action envelopes and ordered signer recovery

This packet covers `action-wire` and its integration test in `hl-node`.
The target is Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The base is `043140db1f03cf49f10d462436a5f385ad28abb3`.

## What surrounds a serialized Action?

The [replica JSON evidence](../RE-017-node115-replica-signed-action-json/README.md)
identified the offsets used by the JSON writer. Cross-references to
`isFrontend` at 0x9380a0 and to the two Action serializers 0x4d84400
and 0x4d86d80 lead to two MessagePack writers, 0x59230d0 and 0x5923510.
Their distinct buffers have the struct-map flag at +0xb and +0x1b.
Each writes a fixmap or fixarray of three through six fields. The
following offsets are relative to a 0x168-byte input.

| Wire order | Field | Native offset | Observation |
| --- | --- | --- | --- |
| 1 | signature | +0x100 | r, s, v in a three-element map or array |
| 2 | vaultAddress | +0x150, +0x151 | When present, 20 bytes in fixed-width prefixed hex |
| 3 | action | +0x10 | One complete embedded Action |
| 4 | isFrontend | +0x165 | Omitted when false, true otherwise |
| 5 | nonce | +0x148 | Unsigned MessagePack integer |
| 6 | expiresAfter | +0, +8 | Omitted when absent, unsigned integer when present |

The count calculation at 0x59230f0 adds three presence flags to three.
The signature writers at 0x53d7120 and 0x53d72b0 use minimal lowercase
prefixed hexadecimal for the two little-endian U256 scalars. The v byte
uses an unsigned integer. Seven synthetic padding bytes following v never
appear in the wire output. The two expiry calls through 0x59d83a0 and
0x59d92b0 occur only after the presence check. The omission of optional
fields applies to arrays too. The array reader can distinguish the
address string from an action container, and a true marker from a nonce.
The count then determines whether an expiry is present.

[envelopes.tsv](envelopes.tsv) contains 511 exact wire values, with
corresponding separately serialized children, native signatures and
recovery outcomes. All 92 action indices have four mode combinations.
The low mode bit selects a named map and the next selects human-readable
data. The low three option bits select vault, frontend and expiry in
that order. The nonce is 0x0123456789abcdef. The optional vault is
twenty 0x03 bytes. Expiry is ignored when its flag is clear. Indices
0, 1, 52, 75 and 81 include all eight option combinations. Both writers
agree on every row. The named binary subset contains 214 records.

## How does the node consume the records?

The sequence writers at 0x52a3940 and 0x5283290 read a pointer and
length at +8 and +16, multiply the count by 0x168 and emit an array.
The [batch outputs](batches.tsv) compare both writers, both values of
the first-element handling flag at +0xc or +0x1c, and the concatenation
of the individual elements. Counts 0, 1, 2, 3, 8, 15, 16 and 17 cover
empty input and the fixarray to array16 transition.

The recovery collector at 0x3713300 reads the chain indirectly from its
caller. At 0x3713360 it copies expiry, nonce and the optional vault into
the signing suffix. It passes the signature at +0x100 and action at +0x10
to 0x36c2050. It advances the input by 0x168 and appends 0x70-byte results.
The recorded probes check each forwarded signature pointer and all 65
bytes, the 32-byte digest at 0x1536a90, and the result count, tag and
projected address order. Twenty mixed frontend pairs across five action
indices produced the same status and digest. The 214 named binary cases
yielded 184 recovery calls, 26 vault errors and four expiry errors.

A first batch setup returned nonce error 0x60 where the probe expected
expiry error 0x90. Both inputs were wrong. The verifier retains the
original case and changes only that nonce to isolate the expiry check.
The mixed sequence shows vault error 0x15, nonce error 0x60, an injected
recovery failure 0x7e, expiry error 0x90 and a later success 0x1a2. The
collector preserves each result. Its separate stop sentinel 0x1a3 and
the exhausted destination path are outside these valid-sized probes.

## Why does EvmRawTx need its own reader?

Arm 8 at 0x2bd0164 calls 0x29aabd0, whose data field uses 0x226b6b0.
The same bytes object has two emitted forms. [evm.tsv](evm.tsv) records
wire lengths and full Keccak-256 hashes for twelve data lengths in each
mode. Byte i is (13i + 7) modulo 256. The 0x3713300 probes compare the
first Keccak input to the named binary map followed by the big-endian
nonce and absent-vault marker. A human-readable hex string would change
that preimage. The named signing reader checks for binary data even in
the immediate nested MultiSig child. The EVM codec can explicitly read
hex into caller storage and re-encode the binary map.

## Reproduction and limits

[envelopes.py](envelopes.py) uses the [named action setup](../RE-005-node115-action-named-wire/probes.py)
and [signing instruction model](../RE-005-node115-action-signing/verify.py).
It authenticates the digest, resolves FDEs, supplies preallocated buffers,
uses the scalar hex path and models the curve boundary with synthetic
identities. The model never starts the captured program. The Rust node
test separately checks public curve recovery through two decoded records.
The [earlier affine calculation](../RE-005-node115-action-signing/recovery.py)
supplies the expected addresses. No signing keys or network access are used.

The implementation is in `src/action-wire/src/user.rs` and
`src/action-wire/src/user/{msgpack,named,signed}.rs`. The Rust tests in
`src/action-wire/tests/signed_envelopes.rs` reject 107,616 proper prefixes
of single records, wrong counts, trailing data, nonminimal scalars,
out-of-range v, a false frontend marker and invalid sequence headers.
These are local rejection rules. Native malformed-input acceptance, writer
failures and full linked identity remain open. The envelope preserves its
child. Converting arbitrary compact L1 payloads into signing maps, applying
account eligibility and submitting actions are outside the reader.

Run from the repository root. The default Python command checks the full
retained outputs. Pass `--write` only for regeneration. Offline checks
and tool versions are in [validation.txt](validation.txt).

```sh
python3 -B research/work-items/RE-005-node115-signed-envelope/envelopes.py
cargo test --offline --locked --manifest-path src/action-wire/Cargo.toml
cargo clippy --offline --locked --manifest-path src/action-wire/Cargo.toml --all-targets -- -D warnings
cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml --test action_signing
```
