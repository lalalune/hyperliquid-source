# RE-012-i11361-simulation-errors: codes and texts of a failed eth_call or eth_estimateGas

- Component ID: RE-012 `hl-node` APIs on synchronized state ([#11361](https://github.com/lalalune/hyperliquid-source/issues/11361)).
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: based on `origin/main` `4e20a02720`. No reference source for the node.
  Halt names are the texts that #115 prints.
- Claim status: observation for `observations.txt` and the two vector files; inference where labelled.
- Scope included: halts and reverts of `eth_call` and `eth_estimateGas`, and the six other error kinds
  listed in `observations.txt`; the same replies in `hl-node`.
- Scope excluded: state override errors, parameter errors, the executor's own choice of an error, and
  every progress gate. No byte window is registered.

## Question

`hl-node` answered -32000 with texts of its own for every halt and for insufficient funds. Which code
and text does #115 give?

## Observations

`verify.py` interprets the `eth_call` poll from the point where it holds the executor's result
(`0x2a2ab85`), the whole adapter of `eth_estimateGas`, and the whole converter `0x5bdbf30` with its
formatting code. Both methods build the same error record.

- **Halts have code -32003**, not -32000: `EVM error: <name>` for 17 halt reasons, `nonce has max value`
  for reason 11, and five texts for the kinds of out of gas (`halt-vectors.tsv`).
- An out-of-gas text ends in a gas figure: the gas used, `max(spent - refund, floor)`, for `eth_call`;
  the tried gas limit for `eth_estimateGas`.
- `insufficient funds for gas * price + value: have <balance> want <cost>` has code -32003. The
  allowance function `0x2a2fd10` stores the value as cost and the balance.
- `gas required exceeds allowance (<limit>)` and `intrinsic gas too low` have code -32000.
- Reverts have code 3 and the output as `data` when it is not empty (`revert-vectors.tsv`, 34
  outputs). The reason is that of `Error(string)`, with `<empty>` for an empty string and U+FFFD for
  invalid UTF-8; or `panic: <kind> (0x11)` for `Panic(uint256)`; or the output itself when it is
  valid UTF-8; or missing.

**Correction.** `src/action-wire` wrote `panic: unknown code (0x02)` for a one-digit unknown panic
code. #115 writes `(0x2)`: only the known codes are padded to two digits.

## Implementation and checks

`action_wire::error_display::revert_message` gives the revert texts, `evm_call.rs` the others. Unit
tests in `evm_call.rs` compare the JSON-RPC error of every representable row;
`tests/evm_call_and_estimate_gas.rs` checks replies over loopback HTTP.

```sh
p=research/work-items/RE-012-i11361-simulation-errors
python3 -B $p/verify.py | diff -u $p/observations.txt -
bash $p/controls.sh
```

`verify.py` rejects two changes to the target and one to an output; `controls.sh` rejects four source
faults. `offline.log` holds the results.

## Limitations

- Hooks: heap, copies, the drop of an output buffer, and the processor feature probe `0x5cadd50`,
  which answers "none".
- `src/evm` has one out-of-gas halt, so `hl-node` prints the basic text also for memory, precompile
  and operand cases. It has no context text for a failed precompile (reason 10, not covered here).
- Inference: a balance below `gas * price + value` gives the insufficient-funds kind with that sum as
  cost, and too long init code gives `max initcode size exceeded`. The executor's choice of the kind
  was not interpreted.
