# RE-004 #3908: refresh of the quote token prices

Assets, Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF VAs, end exclusive.

`Exchange::refresh_quotes` in `harness/l1/src/exchange.rs` is equal to both copies in the node outside the
relocation fields, with an equal unwind program and equal call sites (2,766 B):

| copy | bytes | fields | exchange layout |
| --- | ---: | ---: | --- |
| `0x54c5f30..0x54c6497` | 1,383 | 29 | first |
| `0x54c64a0..0x54c6a07` | 1,383 | 29 | fields from +0x7c0 are 0xb70 further |

One generic source gives both layouts. No other function has either shape and both one-byte shifts fail. The two
functions that store a new token flag map, `0x54c8980` and `0x54c8710`, call them last
(RE-004-i3908-b16-token-flag-maps, which left both bodies open).

## Observed behaviour

1. If the optional token at +0x80 is set, it is added to the token set at +0x3b8.
2. All tokens with flag 0 in the map at +0x378 are visited, then all tokens of a copy of that set.
3. Token 0 gets the value 1. Any other token gets the price from 0x3bf61d0, and is skipped if there is none.
4. The value is stored in the token map at +0x318.
5. The price decimals are byte +0x49 of token 0 minus byte +0x48 of the token. A missing token or an underflow
   panics. When the byte at +0xb9a is 3 and the scaled price is more than 0.05 away from 1, the token's flag is
   looked up again and the result is not used. The purpose of that lookup is not known.
6. Every perp DEX row gets, as `f64` at +0x4e0, the value of 0x3c49220 for its collateral token and 1e9, over 1e9.

The panic Location of the token lookup is 119:33 of `l1/src/spot_meta.rs`, and of the subtraction 1055:9.

Three source forms were needed for equal bytes: the token list and the copied set are temporaries of the loop header,
the loop stands directly in the function, and the decimals are computed in a function of the `l1` crate
that is not marked inline.

## Commands

```
bash research/work-items/RE-004-spot-quote-scales/build.sh
python3 -B research/work-items/RE-004-spot-quote-scales/census.py
```

rustc 1.95.0, ThinLTO, overflow checks, jemalloc. Seven codegen units and an LLVM import limit of 60 (the default
is 100) are build devices: they keep the std collection helpers out of line in this small workspace, as they are in
the node. With other unit counts or the default limit the bodies tried did not match. The two builds are identical.
The control `other_kind` compares the byte at +0xb9a with 2 and differs in one byte. `census.py` uses the comparator of
RE-004-fees-tracker-readers and `offline.log` is its output. Nothing here runs the node.

## Limits

- Callees are bound by address and get no credit. The price 0x3bf61d0, the scale 0x3c49220 and the map insert
  0x4dd4180 are short stand-ins. Four std collection bodies (0x3d71740, 0x51343f0, 0x51d4a80, 0x51e1590) differ in this
  build and have their own packets. `offline.log` marks each callee.
- The two source locations in `l1/src/spot_meta.rs` have other line numbers here.
- `node/src/other.rs` only keeps collection helpers out of line. It claims nothing about the node.
- The source file of the function is not known. The component follows the owner table, where it is a lead.
- Type and field names are inferences.
