# RE-005 · Orders, cancellations and the two signing routes

Target Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The base is `043140db1f03cf49f10d462436a5f385ad28abb3`. The question
is which bytes survive when compact order records are signed, including
nested enum tags, optional builder fields and prices.

## What the serializers read

[arms.tsv](arms.tsv) binds seven calls from 0x2bce570 to individual
FDE ranges using the [prior arm table](../RE-010-action-serialize-tag-dispatch-115/arms.tsv).
All offsets below are decimal bytes relative to the payload after the
Action tag, or to the indicated vector element. Names for the flags
`a` and `f` are wire spellings. This evidence does not assign execution
semantics to them.

| Action | Selected reads and wire form |
| --- | --- |
| cancel | 0x2273f30 advances 16 bytes. Each entry carries a u64 order ID at 0 and u32 asset at 8, written in reverse field order. |
| cancelByCloid | 0x2276da0 advances 20 bytes. The ID occupies bytes 0–15 and the asset starts at 16. Both cancellation actions append f only if byte 24 is true. |
| batchModify | 0x2271f10 advances 80 bytes. A vector of modifications precedes an optional true a flag from byte 24. |
| modify | 0x291dcc0 selects u64 at 8 or 16 bytes at 1 using byte 0. The order starts at 24 and an optional true a comes from byte 80. |
| order | 0x2260dd0 advances 56 bytes. Grouping starts at 80. The builder at 24 uses the high-bit-only word for absence. |
| twapOrder | The first word 2^63 + 1 omits details. Otherwise two nullable slots start at 0 and 32. The six-field twap record reads quantity, minutes, asset and three one-byte flags at 56, 64, 72, 76, 77 and 78. |
| trailingStop | The retracement discriminator and string start at 0 and 8. Size and optional activationPx start at 32 and 56, asset at 80 and flags at 84 and 85. Missing activationPx retains a nil position. |

The record writer 0x2893510 calls 0x41c57f0 on price and size at 16
and 24. This path formats integers in units of 10^-8 without redundant
fraction digits. The sign branch at 0x41c57fe leaves the selected path.
The Rust constructor limits the quantity to 0 through 2^63 − 1.
The order's u32 asset is at 32. The optional client ID at 36 uses a
presence byte followed by 16 bytes. The two flags are at 53 and 54.
The ID preserves byte order in fixed-width prefixed lowercase hex.

At 0x25db0d0 a value of 2 at offset 9 selects a limit order. Byte 0
then indexes the five time-in-force strings at 0x25da920. Otherwise
the trigger reads price at 0, market flag at 8 and tp/sl at 9. Both
limit and trigger retain an outer one-key map inside compact records.
The grouping writer 0x241b550 emits na, normalTpsl, positionTpsl or a
p map containing the u32 at 84. Builder writer 0x2d43ed0 reads a fee
at 48 and an address at 56. It omits s when the length at 40 is zero.
0x2218b20 walks 32-byte shares with u64 at 0 and address at 8.

## Evidence and checks

[orders.py](orders.py) feeds synthetic data to the
[signing instruction model](../RE-005-node115-action-signing/verify.py).
[orders.tsv](orders.tsv) retains 84 compact and named pairs from 336
writer calls. Flipping the human-readable flag leaves these samples
unchanged. The model compares the first Keccak input at 0x36c2050 and
0x36c3180 with the named form plus the nonce 0x0123456789abcdef and
absent-vault marker. The payload case prepends a three-element array
header and prefixed hex for address bytes 21–40 and 41–60. Both use
chain selector 3 with no expiry. The last two columns are the 168
digests at the modeled 0x1536a90 boundary. This adds signing observations
to the [earlier TWAP wire cases](../RE-010-node115-twap-action-wire/README.md).

The first trial used a synthetic shares vector at heap offset 0x1100,
inside the modeled allocator's output region starting at 0x1000.
[overlap.txt](overlap.txt) preserves the failed comparison at byte 319
of order case 2. The two share amounts changed during hashing. Moving
the objects to a separate region at offset 0x100000 restored 127 and
128. The Rust check asserts these values and both addresses separately.

The implementation is in `src/action-wire/src/user/orders.rs`, with
integration in `user.rs` and `user/{l1,msgpack,named}.rs`.
`tests/order_signing.rs` compares typed values, both encodings, the
signing map, direct and payload digests and every proper prefix. Cases
include 15 and 16 entries, all five limit values, four trigger pairs,
absent and empty options, integer and decimal boundaries, bad enum tags,
nonminimal quantities and impossible collection lengths.
`tests/signed_envelopes.rs` also checks the four mode combinations on
the [outer corpus](../RE-005-node115-signed-envelope/envelopes.tsv).
Rejection of malformed inputs is a local canonicality rule. Native
parser errors, failed writes, execution authorization and full binary
identity remain open. No captured program was started and no keys,
networking or chain actions were used.

Run from the repository root. The Python command compares regenerated
tables in memory. Pass `--write` only to replace the tables.
[validation.txt](validation.txt) records the tool versions and results.

```sh
python3 -B research/work-items/RE-005-node115-order-signing/orders.py
cargo test --offline --locked --manifest-path src/action-wire/Cargo.toml
cargo clippy --offline --locked --manifest-path src/action-wire/Cargo.toml --all-targets -- -D warnings
```
