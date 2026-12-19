# RE-011 · #3922 · Receipt `effectiveGasPrice`: the u128 fee rule and its base-fee source

- Component ID: `evm-rpc`
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit / reference commit: none. The alloy names (`calc_effective_gas_price`,
  `eip1559/helpers.rs`) come from the Location string in the binary and label the behaviour
  observed below; no source is copied.
- Claim status: observation for the price dispatch, the three dynamic-fee arms, the result store,
  the callers' metadata copies and the 33 interpreted receipts; inference for the field labels
  (marked).
- Scope included and excluded: the price code of the receipt builder `0x16c1830` (FDE
  `0x16c1830..0x16c33e5`): jump table `0x47c43c` (dispatch at `0x16c305f`), arms `0x16c306f`,
  `0x16c31b1`, `0x16c30e4`, `0x16c314c`, `0x16c3079`, the store at `0x16c325a`; the metadata
  copies of the `eth_getTransactionReceipt` poll `0x2a26d40` (FDE `..0x2a28300`) and the
  `eth_getBlockReceipts` mapper `0x294cfc0` (FDE `..0x294d432`). Excluded: what fills the
  mapper's closure (its captured pointers are not traced here), the origin of the poll's
  0x378-byte record, and the reply after the carry panic (unreachable, see below). No byte window.

Question (left open by RE-011-i3922-receipt-logs): the vectors there fixed the EIP-1559 price
rule only with small u64 values, and the Rust store kept one "effective" u64 per transaction.
What is the exact width and boundary behaviour of `effectiveGasPrice`, where does its base fee
come from, and can the Rust store derive it?

## Reproduce

From the repository root, Linux x86-64, Python 3.12.3, rustc/cargo 1.95.0, LLVM 18.1.3
`llvm-objdump`. Nothing is executed; `tools/x86_115.py` interprets the pinned bytes through the
harness of RE-011-i3922-receipt-logs (`receipt.py`, imported unchanged).

```sh
d=research/work-items/RE-011-i3922-receipt-effective-price
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 -B "$d/verify.py"            # 39 caller checks, 15 builder checks, 33 vectors, 6 mutations
CARGO_TARGET_DIR=work/target cargo +1.95.0 test --offline --locked \
    --manifest-path src/evm-rpc/Cargo.toml --test receipt_effective_price_115 --test receipt_logs_115
python3 -B "$d/rust_mutations.py"    # optional: 6 Rust mutations, each must fail the replay
```

## Evidence

- Change types: non-ui
- Runtime logs: [offline.log](offline.log) (tool versions, digests, verifier output, the Rust
  replay and the Rust mutation results). No target execution.
- Test results: `verify.py` 54 static checks; 33 receipts equal to
  [effective_price_vectors.jsonl](effective_price_vectors.jsonl); six target mutations change
  21, 3, 24, 3, 6 and 2 of 33 receipts; `receipt_effective_price_115` derives all 33 prices and
  30 whole replies byte for byte; `receipt_logs_115` now derives its 27 prices too; 6 Rust
  mutations each fail the replay.
- Proof of change: before this change `RpcTransaction` had a single `gas_price: u64` that the
  receipt reply wrote as `effectiveGasPrice` for every type; the tests supplied the #115 value
  for EIP-1559, EIP-4844 and EIP-7702 rows. Values of 2^64 or more could not be represented.

### Static observations (ELF virtual addresses)

1. Dispatch. `0x16c305f` loads the jump table `0x47c43c` and indexes it with the transaction tag
   (`(%rdx)`, envelope `+0x00`). Entries: tag 0 `0x16c306f` (`movl $0x40`), tag 1 `0x16c31b1`
   (`movl $0x50`), both reaching the 16-byte read `0x16c31b6` (`movq (%rdx,%rax)`,
   `movq 0x8(%rdx,%rax)`); tag 2 `0x16c30e4`, tag 3 `0x16c314c`, tag 4 `0x16c3079`.
2. Dynamic arms (identical code; tag 3 uses short branches). Max fee u128 at envelope `+0x50`,
   priority fee u128 at `+0x60`; base fee `Option<u64>` from `0x50(%rsp)`/`0x48(%rsp)`, which the
   builder copied from its input `+0x00`/`+0x08` (`0x16c186c`, `0x16c194d`). `cmpq $1, 0x50(%rsp)`
   / `jne` → `None` gives the max fee. Otherwise `sub`/`sbb` computes `max_fee - base_fee` and two
   `cmovb` clamp it at 0; `cmp`/`sbb` of the priority fee against that headroom and `jae` give the
   max fee when `priority_fee >= headroom`; else `add`/`adc` gives `priority_fee + base_fee`, with
   the carry leading to `leaq Location` (`0x63f46e0`, `0x63f48c0`, `0x63f47d0`, all
   `z_vendor/alloy-eips/src/eip1559/helpers.rs:24:13`) and `call *0x64df520` (RELATIVE
   `0x1681da0`, the add-overflow panic) at `0x16c31a6`. The carry cannot happen: the sum is taken
   only when `priority_fee < max_fee - base_fee`.
3. Result. Every arm leaves the price in `%rbx:%r14`, stored at builder output `+0x1c0`/`+0x1c8`
   (`0x16c325a`, `0x16c3261`); the writer prints the full 128 bits (vectors 2^64, 2^127 + 1,
   2^128 − 1).
4. Base-fee source, `eth_getTransactionReceipt` poll `0x2a26d40`: after the store answer (tag 2 at
   `0xe40(%rsp)`, `0x2a275a5`) it copies 16 bytes from `0xb40(%rsp)` (record `+0x00`) to
   `0x90(%rsp)`, 16 from `0xb60` (`+0x20`) to `0x160`, and 8 from `0xd78` (`+0x238`) to `0x18`
   (`0x2a275cb..0x2a275f3`), then the whole 0x378-byte record (`0x2a27607..0x2a27614`). At
   `0x2a27c11..0x2a27c86` these become metadata `+0x00`, `+0x10` and `+0x70` at `0x6e0(%rsp)`,
   passed as the third argument (`0x2a27ce2`) of `call *0x64e2248` at `0x2a27cf5`.
   Inference: the record is the block header in alloy's field order (`+0x00` base fee, `+0x10`
   blob gas used, `+0x20` excess blob gas, `+0x238` timestamp): `+0x238` is the value the log
   map writes as `blockTimestamp` (RE-011-i3922-receipt-logs), and the fee-history body reads
   `+0x00` as the base fee and `+0x228`/`+0x230` as gas limit/used in its header rows
   (RE-011-node115-fee-history-block-entries).
5. Base-fee source, `eth_getBlockReceipts` mapper `0x294cfc0`: it builds the metadata at
   `0x90(%rsp)`; `+0x00` and `+0x10` are 16-byte loads through the closure's pointers at `+0x58`
   and `+0x60` (`0x294d01c..0x294d029`, `0x294d15b..0x294d174`), `+0x68` the number through `+0x50`,
   `+0x70` the timestamp through `+0x68`; third argument (`0x294d1d2`) of the call at `0x294d1dd`.
   What the closure points at is not traced here.

### Interpreted vectors

[effective_price.py](effective_price.py) runs `receipt.Receipt` of RE-011-i3922-receipt-logs
(assembler, builder and writer in target code) on one receipt per vector: ten fee cases for each
of tags 2, 3 (one blob) and 4, and three wide legacy / EIP-2930 prices.

| Case (max fee, priority fee, base fee) | #115 `effectiveGasPrice` |
| --- | --- |
| 2^64 + 5, 3, 10 | `0xd` |
| 2^100, 2^64 − 1, 2^64 − 1 | `0x1fffffffffffffffe` (the sum carries into the high word) |
| 20, 10, 10 (priority = headroom) | `0x14` (max fee) |
| 20, 9, 10 | `0x13` |
| 50, 2^128 − 1, 10 | `0x32` (no overflow) |
| 100, 3, 0 | `0x3` |
| 100, 0, 10 | `0xa` |
| 2^128 − 1, 2^128 − 2^64 − 1, 2^64 − 1 | `0xff…fe` (2^128 − 2) |
| 5, 0, 2^64 − 1 (max fee below base, headroom 0) | `0x5` |
| 2^127, 1, none | `0x80000000000000000000000000000000` |
| legacy gas price 2^64 | `0x10000000000000000` |
| EIP-2930 gas price 2^127 + 1 | `0x80000000000000000000000000000001` |
| legacy gas price 2^128 − 1 | `0xffffffffffffffffffffffffffffffff` |

The ten fee cases give the same price for tags 2, 3 and 4. So `effectiveGasPrice` is
`min(max_fee, base_fee + priority_fee)` over unbounded integers (the max fee without a base fee),
printed as a u128.

Target mutations (interpreter only, applied to all three arms): base-fee tag test `$1→$0`
changes 21 of 33; both clamping `cmovb` replaced by nops changes 3 (the max-fee-below-base rows
wrap); `jae→jb` changes 24; `jae→ja` changes 3 (`ja` also needs ZF clear, so headroom 0 and
priority 0 take `0 + base`: the `>=` is observable when the max fee is below the base fee);
the `adc` carry dropped changes 6 (the two carrying sums per tag); the legacy offset `0x40→0x50`
changes 2.

## Implementation and comparison

`src/evm-rpc/src/handlers.rs`: `RpcTransaction.gas_price` is now a u128 (the 16-byte read), and
the new `dynamic_fee: Option<DynamicFee>` keeps the u128 max fee and priority fee of tags 2–4.
`receipt_effective_gas_price` is the arm rule (max fee without base fee; max fee when the
priority fee is at least the clamped headroom; else priority fee + base fee) and
`receipt_price` picks the gas price or that rule. `InMemoryEvmRpcBackend::receipt_reply` passes
the stored block's `base_fee_per_gas` (observations 4 and 5); without a stored block it passes no
base fee (assumption, see below). The fee-history reward reads the widened `gas_price` unchanged.

`tests/receipt_effective_price_115.rs` checks `receipt_price` against all 33 #115 prices and the
whole `eth_getTransactionReceipt` reply against the 30 with a base fee (stored blocks always have
one). `tests/receipt_logs_115.rs` now stores the vectors' fee fields and block base fee instead of
the #115 price, so its replies derive `effectiveGasPrice`; its two vectors without a base fee are
checked through `receipt_price` only (27 prices, 25 whole replies). The other evm-rpc tests gain
`dynamic_fee: None`.

[rust_mutations.py](rust_mutations.py): `>` for `>=`, a wrapping headroom, a missing base fee
taken as 0, the gas price truncated to 64 bits, no base fee passed by the reply, and the dynamic
fee ignored each fail the replay.

Assumptions, not observed: a receipt whose block is not stored takes no base fee (in #115 the
metadata and the timestamp come from the same record, so this case has no #115 counterpart);
stored blocks always carry a base fee (`RpcBlock.base_fee_per_gas` is a `u64`).

## Results and limitations

- Answered: `effectiveGasPrice` is a u128; tags 0 and 1 copy the gas price at `+0x40` / `+0x50`,
  tags 2–4 apply `min(max_fee, base_fee + priority_fee)` (max fee without a base fee) over u128
  fee caps, and the carry panic is unreachable. The base fee is metadata `+0x00`, which the
  transaction-receipt poll copies from the record it also takes the block timestamp from.
- Implemented: the Rust store carries the fee caps and derives the price; the #115 price is no
  longer supplied in any receipt test.
- Not established: what the block-receipts mapper's closure points at; the identity of the
  poll's 0x378-byte record beyond the inference in observation 4; `blobGasUsed` is still a
  stored receipt field in Rust (its #115 derivation is in RE-011-i3922-receipt-logs).
- No byte window and no gate change.

Next question: what does the `eth_getBlockReceipts` caller of `0x294cfc0` capture in the closure
(`+0x40` index start, `+0x48`..`+0x70` block fields, `+0x70` the receipt `Vec`), and is the row
slice the same one the transaction-receipt poll passes?
