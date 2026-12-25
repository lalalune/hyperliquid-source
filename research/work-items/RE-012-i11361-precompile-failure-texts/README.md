# RE-012-i11361-precompile-failure-texts: the text for a precompile that refuses its input

- Component ID: RE-012 `hl-node` APIs on synchronized state ([#11361](https://github.com/lalalune/hyperliquid-source/issues/11361)).
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: based on `origin/main` with PR #18189 (merged). The router and
  its scaled route come from [the scaled route](../RE-021-scaled-precompile-route-115/README.md) and
  [the read dispatcher](../RE-011-i3918-precompile-routing/README.md).
- Claim status: observation for `observations.txt` and `vectors.tsv`; inference where labelled.
- Scope included: a call to a precompile that fails for a reason other than gas: when #115 keeps the
  reason, which reason each input gets, the reply of both methods; the same in `src/evm` and `hl-node`.
- Scope excluded: results of accepted inputs, the Osaka form of `0x05`, every progress gate. No byte
  window is registered.

## Question

`eth_call` of #115 has a reason in the text of some failed precompiles. `hl-node` always printed
`EVM error: PrecompileError`. When is there a reason, and which one?

## Observations

The reply has code -32003 and the text `EVM error: PrecompileErrorWithContext("<reason>")`, or
`EVM error: PrecompileError` without a reason. Both methods build the same record.

**When there is a reason.** The router `0x2a6ab20` stores it at context +0x3a0 (`0x2a6b5da`), and the
driver moves it into the halt if the status is `0x31` (`0x2966514`). The router stores it only

- on the route of the standard precompiles (lookup `0x2a6c360`),
- when the call depth at context +0x388 is 1, that is for the transaction's own call,
- when the error is not out of gas.

So the read precompiles `0x0800` to `0x0814` give no reason (`Invalid token` is dropped), and neither do
the seven precompiles with scaled gas once that is active. `0x0b` to `0x11` are never scaled.

**Which reason.** `vectors.tsv` has 96 refused inputs for `0x05` to `0x11`, through #115's own
precompiles; they give 22 texts. The order of the checks shows in inputs with two faults:

| Precompile | Order |
| --- | --- |
| `0x06`, `0x07`, `0x08` | point by point: coordinates below p, then the curve (and the subgroup in G2) |
| `0x0b`, `0x0d`, `0x11` | padding of the whole input, then point by point: below p, curve |
| `0x0c`, `0x0e` | pair by pair: padding, below p, curve, subgroup |
| `0x0f` | padding of all pairs, then pair by pair: G1, then G2 |

`0x0a` has one text for every failure after the version byte.

## Implementation and checks

`PrecompileResult::Failed` and `Halt::PrecompileFailure` in `src/evm` now hold the reason
(`src/evm/src/precompile_error.rs`). `src/evm` drops it on the scaled route, for the read precompiles and
below the first call. `0x0b`, `0x0d`, `0x0f` and `0x11` now check the padding first, as above; which
inputs are refused does not change. `refused_precompile_inputs_match_115` in
`src/hl-node/tests/evm_simulation_context.rs` sends all 96 inputs to both methods over loopback HTTP.

```sh
p=research/work-items/RE-012-i11361-precompile-failure-texts
python3 -B $p/verify.py | diff -u $p/observations.txt -
CARGO_TARGET_DIR=work/target cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml | cat
bash $p/controls.sh
```

`verify.py` rejects three one-byte changes to the target and `controls.sh` rejects five source faults.
`offline.log` holds the results.

## Limitations

- Hooks in `verify.py`: heap, copies, SHA-256 (`0x5bed690`), the processor feature probes, and the hash
  lookup `0x2a6c360`, which returns the callback of the Prague registry record.
- A well-formed KZG proof that does not verify was not run: the pairing uses instructions that the
  interpreter lacks. By static reading, `0x5bec8c4` gives it the same error as the other failures.
- `hl-node` never uses scaled gas in a simulation. #115 does when the option at state +0x5670 is set and
  the next block number has reached it (`0x433e5e7`); `hl-node` does not keep that option.
- `0x01` to `0x04` and `0x0100` have no input that they refuse in `src/evm`; not compared here.
