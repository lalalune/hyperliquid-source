# RE-010 · The three forms of a signed action body

Target Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Part of #3912.

Question: which bytes does #115 accept as the action in a signed action record, and which named MessagePack action
does each form stand for? The selector 0x38d96c0 was already bound in
[RE-009-i3923-signed-action-selector-115](../RE-009-i3923-signed-action-selector-115/README.md). Its compact order
and MultiSig callees were not. The local node dropped a whole bundle when one body used either of them.

## Observations

| Address | Bytes | What it reads |
| --- | --- | --- |
| 0x38d96c0 | 1,428 | selector byte, then one of the three forms; ecx = 1 permits a MultiSig |
| 0x36ac420 | 1,762 | selector 1: the compact order |
| 0x3be5340 | 1,004 | one row of the compact order |
| 0x3c262a0 | 1,331 | selector 2: the packed MultiSig, record reader 0x31fe860 |

The caller 0x38d8420 (call at 0x38d8634) passes 1. The body inside a MultiSig gets 0, so a MultiSig cannot hold
another one in any form (error 0x121). An empty body is error 0x8b, a selector above 2 is 0xb2 with the byte.

**Compact order.** All words are big-endian.

- Grouping u32: 0 na, 1 normalTpsl, 2 positionTpsl, and n for p = n - 3. p above 100,000,000 is error 0xb5.
- Builder byte: 0 none; 2 address and u64 fee; 3 the same, a count byte and count times address and u64 share. A zero
  count and every other byte are error 0xb1. A missing byte is 0x82 and a short field 0x83.
- Rows up to the end: asset u32, price u64, size u64, flag byte, then a trigger price u64 for codes 4 to 7 and a
  16-byte client ID for bit 6.
- Flag: bit 0 is_buy, bit 1 reduce_only, bits 2 to 5 the code, bit 7 ignored. Codes 1 Alo, 2 Gtc, 3 Ioc, 4 and 5 tp
  (market, limit), 6 and 7 sl (market, limit), 8 FrontendMarket, 9 LiquidationMarket. Others are error 0x88.
- Trigger price, price (0x69) and size (0x6a) must be below 2^63 - 1. They are tested in that order and before the code.
- 0x3be5340 alone also has errors 0x86 (length) and 0x87 (flag against length). The caller sizes a row from its flag,
  so a body cannot reach them.

**Packed MultiSig.** One MessagePack record `MultiSigVecData`: `signature_chain_id`, `multi_sig_user`, `signatures`,
`outer_signer`, `inner_custom_vec`, as an array of five or a map in any order, keyed by name or index. Unknown fields are
skipped, and a repeated or missing field is an error. `inner_custom_vec` is binary, text or an array of bytes and holds a
complete body with its own selector. Every failure of the reader is 0xc0. Bytes after the record are ignored, as they
are after a MessagePack action. Blanks inside hex text are skipped but counted for the length: an address with one blank
is accepted and ends in a zero byte.

## Method and checks

[verify.py](verify.py) runs the functions from the pinned file with `tools/x86_115.py`. It gives each accepted action
to the Action serializer 0x2bce570 with named fields, which is the form that the signer hashes (RE-005-node115-order-signing).
It gives each accepted compact order to the writer 0x37b97a0, which must return the same bytes except bit 7 of a row flag.
[vectors.tsv](vectors.tsv) has 998 bodies: 362 accepted, 636 refused, 500 of the cases being single-byte changes at fixed
pseudorandom places. Two controls change the priority and price limits in the code and see an accepted order refused.
The harness adds `bcmp` and two SSE2 register forms that the shared emulator lacks. Allocation and `memcpy` are modeled.

`src/action-wire/src/user/body.rs` implements the forms. `tests/signed_body_forms_115.rs` compares every row: result,
error tag, error byte and the whole named action. `decode_signed_action_bundle` in hl-node uses it, and
`compact_action_bodies_execute_like_their_named_form` runs one signed order through a certified block in both forms.

## Unknowns and limits

- Error payload text of 0xc0 is not compared.
- A MessagePack body (selector 0) is framed here and its schema is checked by the existing named readers, which may accept
  fewer spellings than #115. The corpus covers selector 0 only for noop and multiSig.
- Floats in a `v` or a field name are not in the corpus, since the emulator does not decode their formatting code.
- 0x36ac420, 0x3be5340 and 0x3c262a0 have no byte-equal rebuild. Nothing is registered for them.

```sh
python3 -B research/work-items/RE-010-i3912-signed-action-body-forms/verify.py
cargo test --offline --locked --manifest-path src/action-wire/Cargo.toml --test signed_body_forms_115
```
