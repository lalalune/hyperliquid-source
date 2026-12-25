# RE-010 #3912: how the node orders maps and sets in an action body

- Component ID: `action-wire`
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Claim status: observation under instruction emulation of the pinned file; the node is not started
- Scope: the 17 arrays that [RE-010-i3912-written-action-bodies](../RE-010-i3912-written-action-bodies/README.md)
  (`order.tsv`) lists as map or set, read by the body reader `0x38d96c0`. No progress gate is requested.

Question: when a client signs an action with these arrays in another order, which bytes does #115 hash?

## Observations

The reader sorts each array, and the named serializer `0x2bce570` writes the sorted form. The key order is the same rule
at every place where a key type occurs:

| Key | Places | Order |
| --- | --- | --- |
| Text (tokens, template keywords) | 9 maps | UTF-8 bytes: `1 A B _ a a-b ab b kw10 kw2 ~ é` |
| 20 or 32 byte hex | 2 maps, 1 set | the bytes |
| Asset number | 2 sets | the number, over all MessagePack widths |
| Validator profile `power-address-address` | 2 sets | the power as a number, then the two addresses: 9, 10, 100, 2^63, 2^64 - 1 |

A repeated map key is refused with tag 0xc0. A repeated set element is dropped. Both rules, and the order, also hold for
the inner sets of `liquidate` and for an action inside a MultiSig (order only; repeats were not run there).

## Method and checks

[verify.py](verify.py) takes up to two accepted actions for each array, reverses and rotates the elements, repeats one, and
replaces the keys by a mixed list (each key is first tried alone; keys the reader refuses are left out). Each input runs
through `0x38d96c0` and `0x2bce570` with the harness of the packet above. [vectors.tsv](vectors.tsv) has 210 inputs:
170 accepted, 40 refused.

`SignedBody::named` in `src/action-wire` now applies these rules (`src/user/body/sorted.rs`).
`tests/signed_body_order_115.rs` compares all 210 results. hl-node reads client bundles through that function, so a body
signed in another order gives the same signed form there as in #115.

```sh
python3 -B research/work-items/RE-010-i3912-signed-body-order/verify.py
cargo test --offline --locked --manifest-path src/action-wire/Cargo.toml --test signed_body_order_115
```

## Limits

- Other spellings that #115 accepts and rewrites (binary addresses, amounts with trailing zeros) are mostly still refused by the
  local readers.
- Next question: which of the other accepted spellings change the signed form, and which are refused.
