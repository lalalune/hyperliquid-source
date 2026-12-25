# RE-011-i3918-transaction-execution: whole HyperEVM transactions, #115 against `src/evm`

- Component ID: `evm` ([#3918](https://github.com/lalalune/hyperliquid-source/issues/3918)).
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
- Source commit / reference commit: based on `origin/main` `b2feeec38f`. The enum order of revm's errors
  and halt reasons was read in the cached crate `revm-context-interface` 41.0.0
  ([revm version](../RE-011-i3918-revm-version/README.md)). No code is copied.
- Claim status: observation for `observations.txt` and `cases.txt`; inference where labelled.
- Scope included: the block context (`0x433dc40`), the transaction fills of types 0, 1, 2 and 4,
  validation, execution and settlement (`0x433e7a0`), the state handed to the commit.
- Scope excluded: the read precompiles, a valid KZG proof, the scaled precompile gate, the choice of
  transactions and the receipts of the builder `0x29a6b90`, system transactions, the state hash. No byte window is registered
  and no progress gate changes.

## Question

Does `src/evm` give the result, the logs and the state that #115 gives for the same transaction? Which
fork, chain ID, beneficiary and `prevrandao` does #115 use? The executor had listed the last three as unknown,
and `hl-node` ran `eth_call` with Prague rules.

## Method

`node.py` interprets the target's own instructions, from the block context to the call that commits the
state. Nothing is executed natively. Python answers the calls that leave the EVM: the reads of an account
(`0x3d48970`), a slot (`0x3d48700`) and code (`0x3d48830`), the commit (`0x38c3240`), the allocator, the libc
memory functions and the clock. The chain spec, the opcode table, the gas parameters, the journal, Keccak and the precompiles
are the real code.

`cases.txt` holds each input and what #115 answered:

- 185 written cases: fees, refusals, environment, access prices, SSTORE triples, halts, calls, creation,
  SELFDESTRUCT, precompiles
- 1,280 opcode cases: each of the 256 bytes on an empty stack, with almost no gas, on 17 words, with too little gas
  and inside STATICCALL
- 700 programs from a fixed seed, 300 of them with a gas limit that ends the last transaction early
- 72 calls of MODEXP: 32 written ones (zero, one, even and wide moduli, cut input, lengths up to 2^256 - 1, the least gas)
  and 40 drawn ones

`src/evm/tests/transaction_execution_115.rs` replays all of them through `BlockExecutor` and compares the
kind and reason of the result, gas, refund, output, created address, logs and every account and slot after
each transaction.

## Observations

**Block context.** For all four chains, both lanes, four times from 1970 to 2096 and three block numbers, the fork byte
(+0x148) is 11, Cancun. The chain IDs are 996 to 999. Beneficiary and `prevrandao` are zero, and `prevrandao`
is present. Type 4 transactions are refused with tag 29 (`Eip7702NotSupported`), CLZ halts as not activated,
`0x0b` to `0x11` and `0x100` are ordinary cold accounts, and there is no calldata floor.

**Tip.** `(price - base fee) * gas used` is credited to the zero address.

**Failed state reads.** A failed account or slot read counts as an absent account or a zero slot, and failed code as
empty code. The transaction goes on. `src/evm` has no failing reads.

**MODEXP.** `0x05` is priced by EIP-2565 with a floor of 200 gas. A base or modulus length above 2^64 - 1 halts with `Modexp
limit all input sizes.`; an exponent length above it only makes the price huge, and with empty base and modulus the
call succeeds for 200 gas. Base, exponent and modulus end where the input ends and continue with zeros. `src/evm`
already did all of this.

**Differences found in `src/evm` and `hl-node`, all fixed here**

| #115 | Before |
| --- | --- |
| Cancun in `eth_call` and `eth_estimateGas`, no calldata floor | Prague |
| tip to the zero address | tip dropped by default |
| signed chain ID must be the block's (tag 12) | not checked |
| a creation returns the deployed code as output | empty output |
| STATICCALL touches its target, so an empty account is deleted | not touched |
| the loop takes the [static price](../RE-011-node115-dispatch-static-gas/README.md) first, so out of gas comes before stack and activation errors | reported the later error |
| CALL family pays 100 before the memory | after it |
| DUP without its operand halts as `StackOverflow` | `StackUnderflow` |

The enum `HyperEvmSpecId` had numbers from 12 to 17 that are not in the target; it now has revm's. The compare
with 14 at `0x433df33` is an Amsterdam switch, not a Cancun one. Tests that pinned the old rules now expect the
target's: two of STATICCALL, the calldata floor, the CALL price in the out-of-gas table and the BLS12-381 calls of `hl-node`.
The [BLS12-381 refusal texts](../RE-012-i11361-precompile-failure-texts/README.md) are still compared, directly in `src/evm`.

After the fixes there is no difference in `cases.txt`, nor in 2,700 more seeded programs and 1,100 more
shortened ones that are not stored (`offline.log`).

## Reproduce

Python 3 with capstone 5.0.7, the pinned binary in `artifacts/node/115/hl-node`, Rust 1.95.0:

```sh
p=research/work-items/RE-011-i3918-transaction-execution
python3 -B $p/verify.py | diff -u $p/observations.txt -     # about 10 minutes, one core
CARGO_TARGET_DIR=work/target cargo test --offline --locked --manifest-path src/evm/Cargo.toml
(cd $p && sha256sum -c MANIFEST.sha256)
```

`verify.py` derives `cases.txt` again and changes one immediate of the target in seven places; each change
must alter a case. The Rust test also requires that five other rule sets fail: no tip, Prague, Paris, chain ID 1,
cold read precompiles.

## Limitations

- Inference: the names Cancun, Prague and those of errors and halts come from revm's enum order.
- The commit is a hook. It keeps touched accounts, deletes empty and destroyed ones with their slots and writes changed
  slots. [The commit packet](../RE-011-i3918-state-commit/README.md) runs the real one. It also corrects an earlier
  statement here, that an emptied account keeps its slots; no case has such an account.
- `cpuid` reports no optional feature, so the portable code paths ran.
- `src/evm` does not separate the 2,300 gas rule of SSTORE from plain out of gas, nor an unknown opcode from one
  of a later fork. #115 prints the same text for the first pair; the replay accepts both.
- The four chains are the ones the block's chain field can name.
- MODEXP allocates with `calloc` (`0x6355900`, slot `0x64df598`), which Python answers like `malloc`. The real one sets
  up its bin table on the first call and stopped the interpreter at `0x6353321`.

Next question: does the builder `0x29a6b90`, run whole over a block of these transactions, give the block that
`build_evm_block_and_apply_l1_effects` gives?
