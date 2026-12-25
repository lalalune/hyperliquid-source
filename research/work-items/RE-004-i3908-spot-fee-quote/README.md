# RE-004 #3908: fee of a spot trade in units of a token (0x2bbfd50)

Component `assets`, Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
Bounded question: can the complete FDE `0x2bbfd50..0x2bc0044` be rebuilt from independent Rust? No gate changes.

## Result

One first-party FDE, 756 B, with no difference outside relocation fields (683 B raw-equal). All 19 relocation fields
refer to the expected destination. The nine constant-pool references hold the same bytes in the rebuild and the node.

## Observed

- Arguments: a `u32` rate, a pair index, two `u64` factors and a context. The result is an error or a `u64`.
- Without a token at context `+0x80` the error is `0x10a`.
- The price of the token comes from a map at `+0x318`, which is a sorted ring or a tree. If the token is not there,
  `0x3c49360` computes it from the metadata at `+0x90`.
- The product of the two factors must not overflow and must be below `i64::MAX`, otherwise the error is `0x154`.
- `0x3c49220` receives the metadata, the second word of the pair's row (`l1/src/spot_meta.rs:590:25`) and the
  product. `0x4217e60` receives that result, the token, the price and `true`.
- The returned amount is multiplied by `rate / 1e8` and rounded. If `0x4217e60` returns nothing or the factor is
  above 1.01, the error is `0xb6`.

## Source shape

- The price lookup is a method that takes the token by value. Its copy then shares a stack slot with the error.
- The limit on the product is a branch, not `Option::filter`, which stores the error tag earlier.
- The last error is built in a `match`. With `ok_or` the unused error is dropped, which the node does not do.
- An error `0x6d` is built and dropped, but no path returns it. The rebuild gets this from a conversion of the product
  to `i64`, which cannot fail after the limit. Which check the node's source has there is unknown.

## Inferred or unknown

Names are inferences, including "fee" and "quote". The two callers, `0x22efa60` and `0x2c2de60`, are in `orderbook`
packets about spot fills and order references. The meaning of the error tags is unknown. The called functions,
`round` and jemalloc are boundaries, and the harness's stand-ins for them only return simple values for the tests.

## Reproduce

From the repository root, with rustc 1.95.0 and Python 3:

```sh
bash research/work-items/RE-004-i3908-spot-fee-quote/replay.sh   # two clean builds and unit tests
python3 research/work-items/RE-004-i3908-spot-fee-quote/census.py --verify
python3 -m unittest tests.test_assets_i3908_spot_fee_quote_115
```

[offline.log](offline.log) is the replay output. The harness has no dependencies and no lockfile. The test flips
one bit outside and inside the relocation fields and in each constant as negative controls. The captured node was only
read, never executed. MIT.
