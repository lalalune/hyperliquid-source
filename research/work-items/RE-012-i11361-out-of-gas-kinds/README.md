# RE-012-i11361-out-of-gas-kinds: which out-of-gas text a simulation gives

- Component ID: RE-012 `hl-node` APIs on synchronized state ([#11361](https://github.com/lalalune/hyperliquid-source/issues/11361)).
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: based on `origin/main` `837a42a364` with PR #18172. The opcode
  tables come from [the stack and memory opcodes](../evm-stack-memory-opcodes-115/README.md) and
  [the storage opcodes](../RE-011-stack-control-flow-115/README.md).
- Claim status: observation for `observations.txt` and `vectors.tsv`; inference where labelled.
- Scope included: the status byte of a frame, its halt text, the operand and memory checks of 13
  opcodes, the result of a precompile, the same texts in `src/evm` and `hl-node`.
- Scope excluded: `EXTCODECOPY`, `CREATE2` and the other call opcodes, context text of a failed
  precompile, every progress gate. No byte window is registered.

## Question

#115 has four out-of-gas texts for `eth_call` and `eth_estimateGas`
([error texts](../RE-012-i11361-simulation-errors/README.md)). `src/evm` had one kind, so `hl-node`
always printed the first. Which failure gives which text?

## Observations

`0x299c6d0` turns the status byte of the frame into the reason and detail of the halt:

| Status | Text | Where it comes from |
| --- | --- | --- |
| `0x20` | `gas required exceeds` | price of an opcode, also per word or byte |
| `0x21` | `gas exhausted during memory expansion` | `0x45244c0`, the memory expansion |
| `0x23` | `gas exhausted during precompiled contract execution` | `0x5be6a80`, the result of a precompile |
| `0x24` | `invalid operand to an opcode` | a memory offset or length of more than 64 bits |
| `0x25` | `gas required exceeds` | not produced here |

`vectors.tsv` has 3,108 runs of the handlers in table `0x6485ef8`. The other four tables give the same
status in 312 runs each. The order of the checks decides which text a call gets:

1. length above 64 bits: `0x24`
2. `RETURNDATACOPY` outside the return data: `0x2e`; `CREATE` code above the limit: `0x35`
3. price for the words, bytes or topics: `0x20`
4. offset above 64 bits, unless the length is 0: `0x24`; `MCOPY` checks both offsets here
5. memory: `0x21`, also for an end above 64 bits

`CREATE` pays its fixed price after the memory (`0x4338e59`).

A precompile that is out of gas, or whose result costs more than the gas given, gives `0x23`. Every
other error gives `0x31`, `PrecompileError`.

## Implementation and checks

`src/evm` has three new halts, `MemoryOutOfGas`, `PrecompileOutOfGas` and `InvalidOperand`, and checks in
the order above. It paid for the words after the memory before; the total price is the same. `hl-node` prints
the four texts. `out_of_gas_kinds_match_115` in `src/hl-node/tests/evm_simulation_context.rs` runs a
contract for each vector over loopback HTTP and compares the text, except 153 rows of `CREATE` and
`CALL` that go on to other prices.

```sh
p=research/work-items/RE-012-i11361-out-of-gas-kinds
python3 -B $p/verify.py | diff -u $p/observations.txt -
CARGO_TARGET_DIR=work/target cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml | cat
bash $p/controls.sh
```

`verify.py` rejects three one-byte changes to the target and `controls.sh` rejects four source faults.
`offline.log` holds the results.

## Limitations

- A run ends when the memory expansion succeeds, hashing starts or `CALL` looks up its account; `vectors.tsv`
  calls that `paid`. The word and byte prices in the table at host +0x250 are the published ones, set by
  `verify.py`; #115's own table was not read.
- `EXTCODECOPY` and `CREATE2` use the same order in `src/evm` without a comparison. In `EXTCODECOPY` the
  account access is paid first.
- `src/evm` ends any memory above 4 GiB with `0x21`; within 30,000,000 gas #115 does the same.
- A precompile called directly that fails for another reason has a text of its own in #115 (reason 10).
  `hl-node` prints `PrecompileError`.
