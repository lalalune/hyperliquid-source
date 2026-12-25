# RE-011-i3918-system-contract-gas: the three system contracts, #115 against `src/evm`

- Component ID: `evm` ([#3918](https://github.com/lalalune/hyperliquid-source/issues/3918)).
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
- Source commit / reference commit: based on `origin/main` `6f79356643`. No external code is used.
- Claim status: observation for `observations.txt` and `calls.txt`; inference where labelled.
- Scope included: outcome, gas, refund, output, logs and storage of calls to `0x33..33` (CoreWriter), `0x22..22` (HYPE) and
  `0x55..55` (wrapped HYPE); what the installer `0x434d2c0` writes.
- Scope excluded: size, hash and bytes of the code, which differ on purpose; the rest of `0x434bda0`. No byte window is
  registered and no progress gate changes.

## Question

`src/evm` has contracts of its own instead of the embedded ones. Can a caller tell them apart by gas or result?

## Method

`gen.py` runs the embedded code in the interpreter of
[the transaction packet](../RE-011-i3918-transaction-execution/README.md) and writes inputs and results to
`calls.txt`, never the code. There are 708 calls:

- payload lengths, offsets and lengths of `sendRawAction`, all functions of wrapped HYPE, short calldata, sent value
- one selector below and one above each known one
- each direct call again with the least gas that gives the same end and with one less
- calls through contracts that log the gas left and the returned data, and that answer a withdrawal by stopping,
  logging their gas, reverting, halting, returning data or calling back

The installer runs over three different states before it.
`src/evm/tests/system_contract_gas_115.rs` replays everything.

## Observations

Before this change 657 of the first 699 calls differed. What was wrong besides the gas:

| #115 | Before |
| --- | --- |
| HYPE reverts when there is calldata | logged a deposit |
| wrapped HYPE takes an unknown selector as a deposit | reverted |
| `name()`, `symbol()`, `decimals()` answer | reverted |
| missing arguments revert | read as zero |
| `withdraw` gives the receiver 2,300 gas, also without a value | all gas, so it could call back |
| a refused `withdraw` returns the receiver's data | no data |
| `transferFrom` with too small an allowance costs too little for a balance write before the check | wrote first |
| a new account of the installer has nonce 0, an old one keeps its nonce | nonce 1 |
| the installer writes name, symbol and decimals to slots 0 to 2 | nothing |

`sendRawAction` with an empty payload costs 24,913 gas beyond the intrinsic gas, about 23,000 more than its log
needs. All other totals are in `observations.txt`. An SSTORE needs more than 2,300 gas left, so some
calls need more than they spend; that is the `+` there.

## Implementation

`src/evm/src/system_contracts.rs` is written anew from these measurements. Its assembler counts the gas along each
path and pads it to the measured total. A total that a path cannot reach stops the build of the code. Now all 708 calls and
9 installations are equal.

## Reproduce

Python 3 with capstone 5.0.7, the pinned binary in `artifacts/node/115/hl-node`, Rust 1.95.0:

```sh
p=research/work-items/RE-011-i3918-system-contract-gas
python3 -B $p/verify.py | diff -u $p/observations.txt -     # about 5 minutes, one core
CARGO_TARGET_DIR=work/target cargo test --offline --locked --manifest-path src/evm/Cargo.toml
(cd $p && sha256sum -c MANIFEST.sha256)
```

`verify.py` derives `calls.txt` again and changes two bytes of the embedded code, the turns of the loop and the gas for the
receiver; each change must alter a call.

## Limitations

- `EXTCODESIZE`, `EXTCODEHASH`, `EXTCODECOPY` and `eth_getCode` of the three addresses still differ, and so does any
  state hash over them.
- Equality is shown for the calls in `calls.txt`. That the totals hold for all inputs of a path is an inference from
  the paths being constant apart from the payload of `sendRawAction`, tested up to 5,000 bytes.
- Name and symbol are read as short strings (up to 31 bytes), as the installer writes them.

Next question: what do the system transactions of `0x434bda0` do after the installation?
