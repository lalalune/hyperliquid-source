# RE-012-i11361-estimate-gas-search: how eth_estimateGas finds its answer

- Component ID: RE-012 `hl-node` APIs on synchronized state ([#11361](https://github.com/lalalune/hyperliquid-source/issues/11361)).
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: based on `origin/main` `4e20a02720`. No reference source for the node.
- Claim status: observation for `observations.txt` and `vectors.tsv`; inference where labelled.
- Scope included: the gas limits the adapter `0x2a07040` tries, their order, its answer, and which
  error it gives when a run fails; the same search in `hl-node`.
- Scope excluded: error texts and codes ([next packet](../RE-012-i11361-simulation-errors/README.md)),
  state overrides, the executor `0x2962aa0` and every progress gate. No byte window is registered.

## Question

`hl-node` answered the smallest gas limit that works. What does #115 answer?

## Observations

`verify.py` interprets the whole adapter. The executor is a model transaction that needs a given gas
limit and reports given gas numbers, so the tried limits and the answer are those of #115.

1. A call without data to an address without code runs first at 21,000 gas, whatever gas limit the
   request gives. If it succeeds the answer is 21,000. Its failure is dropped.
2. The first full run is at the highest limit: the request's `gas`, at most 30,000,000, and at most
   what the caller can pay (`0x2a2fd10`) when the price is not zero.
3. The second run is at `(used + refund + 2300) * 64 / 63` if that is below the highest limit.
   `used` is `max(spent - refund, floor)`; the refund counts as 0 when the floor is the larger.
4. A search follows, first at `min(3 * used, middle)`, then at the middle of the interval. It stops when
   the interval has one element or is **narrower than 1.5% of its upper end** (constant `0x4596b0`),
   and the answer is the upper end. So a transaction that needs 53,000 gas gets 53,793.
5. Failures:

| Run | Result | Answer (error kind) |
| --- | --- | --- |
| first | gas limit under the intrinsic gas (8) | 6, with the limit |
| first | halt | the halt, no further run |
| first | revert, request without `gas` and `gasPrice` | the revert |
| first | revert, or kinds 9 and 10, request with `gas` or `gasPrice` | one more run at the block gas limit (`0x2a05ac0`): success gives 17 with the request's limit, else that run's own failure |
| second | any executor error | that error |
| search | 8: the limit was too low; 9 and 10: too high; other kinds: that error | |

The request reader `0x1e26230` puts the two members that decide about the extra run at +0x0
(`gasPrice`) and +0x80 (`gas`); `maxFeePerGas` does not count.

## Implementation and checks

`src/hl-node/src/http_server/gas_search.rs` is the search; its unit test replays every row of
`vectors.tsv` whose first run succeeds, tried limits included. `evm_call.rs` does the transfer shortcut, the first run and
the extra run. `tests/evm_call_and_estimate_gas.rs` checks real transactions over loopback HTTP:
creation (53,793) and the EIP-7623 floor (23,897) are also rows of `vectors.tsv`.

```sh
p=research/work-items/RE-012-i11361-estimate-gas-search
python3 -B $p/verify.py | diff -u $p/observations.txt -
bash $p/controls.sh
```

`verify.py` rejects four changes to the target and one to the constant; `controls.sh` rejects four
source faults. `offline.log` holds the results.

## Limitations

- Hooks: environment builder and request preparation (covered by the
  [context packet](../RE-012-i11361-simulation-context/README.md)), account and allowance reads,
  executor, copies and drops. The integer-to-double block at `0x2a08a49` is one step in the
  interpreter; its 18 instructions and its constants are compared.
- Error kinds 9 and 10 ("intrinsic gas too high", "gas limit too high") cannot happen in `hl-node`,
  which has no limit above 30,000,000; the search does not model them.
- That the executor accounts gas as `hl-node` does is not part of this packet.
