# RE-011-i3922-tx-index-text-115: the text #115 accepts as a transaction index

- Component ID: evm-rpc (issue #3922; bugs #18813 and #18831)
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Question: which strings `eth_getTransactionByBlockNumberAndIndex` and
  `eth_getTransactionByBlockHashAndIndex` read as an index, and which they refuse.
- Addresses are ELF virtual addresses. The binary is parsed and interpreted offline, never executed.

## Reproduce

    python3 -B research/work-items/RE-011-i3922-tx-index-text-115/verify.py          # #115 side
    python3 -B research/work-items/RE-011-i3922-tx-index-text-115/verify.py --rust   # + evm-rpc replay

Output: `offline.log` (with `--rust`). Tool: `tools/x86_115.py`.

## Observations

1. Both outer polls (`0x2d07e10`, `0x2d0ab90`) reach one decoder, `0x26e6440..0x26e6b72`, for
   positional and for named parameters. `verify.py` checks each direct call.
2. For a JSON string, `0x26e65fe` compares the first two bytes with `0x7830` (`0x`).
   - Equal: the rest is hex (`0x26e6942`). Digits of either case.
   - Otherwise: the whole text is decimal (`0x26e6609`).
3. Both arms skip one leading `+` (`0x26e6674`, `0x26e697f`). A `-` is no digit, and a sign alone or
   an empty text is an error.
4. Neither arm refuses leading zeros or limits the length. From 17 characters on, each step is
   checked for overflow (`0x26e66ca`, `0x26e69dc`), so only a value of 2^64 or more is refused.

`vectors.tsv` holds the decoder's answer for 1842 texts (UTF-8 bytes in hex, then the value or
`error`): 165 accepted, 1677 refused. Six one-byte mutations of the decoder each change answers.

## Inference

The two arms are `u64::from_str_radix(rest, 16)` and `str::parse::<u64>`. The Rust replay agrees on
all vectors.

## Source change

- `src/evm-rpc/src/handlers.rs`: `parse_index_text` replaces `parse_hex_u64`. Before, `0X1` was read
  and `5`, `+5`, `0x+0` and more than 16 hex digits were refused.
- `src/hl-node/src/http_server/evm_rpc_views.rs`: `/evm` uses the same function.
- `src/evm-rpc/tests/hex_u64_strict.rs` asserted that `0x+0` is refused. No #115 evidence backed
  that, and the decoder reads it as 0, so the assertion is reversed.

#18813 and #18831 also ask to refuse leading zeros. #115 accepts them, so that part is not done.

## Limits

- The replay starts at `0x26e65f3`, after the JSON string is read. JSON numbers and other JSON types
  are not replayed here.
- The error text is not compared; the reply is -32602 as before.
- No byte window is registered and no gate is requested.
