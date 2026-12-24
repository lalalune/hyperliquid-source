# RE-012-node115-tx-index-text: which transaction-index strings does #115 accept?

- Component ID: evm-rpc (`src/evm-rpc`, `src/hl-node`)
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit / reference commit: based on `11fddfba` (PR #18911)
- Claim status: observation for the decoder and its call sites; the Rust reader
  is validated against the interpreted vectors
- Scope included: the string arm of the index decoder `0x26e6440`
  (`0x26e65f3..0x26e6a4d`) and the replies of
  `eth_getTransactionByBlockNumberAndIndex` and
  `eth_getTransactionByBlockHashAndIndex`.
  Excluded: the JSON-number arm (read, not interpreted), the error text #115
  builds, and strings with JSON escapes (a separate reader hands the decoder
  the unescaped text). No gate is requested.

## Reproduce

```sh
python3 -B research/work-items/RE-012-node115-tx-index-text/verify.py \
  | diff -u research/work-items/RE-012-node115-tx-index-text/offline.log -
(cd src/evm-rpc && cargo +1.95.0 test --locked --test tx_index_115 --test hex_u64_strict)
(cd src/hl-node && cargo +1.95.0 test --locked --test evm_rpc_tx_index_0x_prefix)
```

Python 3 with Capstone 5.0.7, Rust 1.95.0, the #115 binary from Git LFS. The
binary is parsed and its instructions are interpreted in Python; it is never
executed.

## Evidence (virtual addresses)

`0x26e6440` is one FDE of 1,842 bytes. All five direct calls to it in `.text`:

| Call site | Function | Reached from |
| --- | --- | --- |
| `0x1ebc1d9`, `0x1ebc280` | `0x1ebbd40` | (block number, index) parameters |
| `0x1f1f44b`, `0x1f1f4f6` | `0x1f1ee60` | (block hash, index) parameters |
| `0x1d6c1e7` | `0x1d6c160` | the next-value reader called by `0x2d10750` |

| Step | Instructions | Meaning |
| --- | --- | --- |
| Prefix | `0x26e65f8..0x26e6603` | two bytes or more and the word `0x7830` (`0x`); `0X` is not compared |
| Hex | `0x26e6942..0x26e6a22` | one optional `+`, then digits; `and 0xdf` folds letter case; no leading-zero test; an overflow is an error, a digit count is not |
| No prefix | `0x26e6609..0x26e6710` | one optional `+`, then **decimal** digits, with overflow checked |
| Errors | `0x26e6a2f`, `0x26e6a5e` | empty text, a lone sign, a bad digit, overflow |

Inference: this is `usize::from_str_radix(rest, 16)` after `0x`, and
`str::parse::<usize>()` otherwise, as in the published `alloy` `Index` type.

So `"0XA"` is refused because it is read as decimal, `"0xA"` is 10, and
`"0x0001"`, `"0x+1"`, `"5"` and a 17-digit `"0x0ffffffffffffffff"` are indexes.

## Implementation and comparison

`parse_tx_index_text` in `src/evm-rpc/src/tx_index.rs` holds the rule; the
handlers of both crates call it. `JsonVal::as_u64_strict` is unchanged.

[vectors.tsv](vectors.tsv) has 432 strings (12 heads by 36 tails, without
duplicates, and four words) with the interpreted result. Each is sent to both
methods, 864 replies per crate:

| Crate | Replies unlike #115 before | After |
| --- | ---: | ---: |
| `src/evm-rpc` at `11fddfba` | 116 | 0 |
| `src/hl-node` at `11fddfba` | 88 | 0 |

`src/evm-rpc/tests/hex_u64_strict.rs` expected -32602 for the index `0x+0`.
It had no address behind it and disagrees with `0x26e697f`, so its two index
requests now expect the transaction. Its `as_u64_strict` cases stay.

## Results and limitations

- Five one-byte corruptions of the interpreted code each change the vectors
  ([offline.log](offline.log)).
- The interpreter covers only the instructions of this window. It is a model
  of x86, not a run of the node.
- An accepted index beyond the block's transactions is `null` here; that reply
  was not re-derived.

Next question: do the other quantity readers of the EVM RPC (fee history,
simulation fields) share this decimal fallback, or do they use `ruint`?
