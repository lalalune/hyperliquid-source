# RE-011-i3918-evm-block-cadence: at which L1 blocks #115 builds an EVM block

- Component ID: `evm` ([#3918](https://github.com/lalalune/hyperliquid-source/issues/3918)).
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
- Source commit / reference commit: based on `origin/main` `04d5e89c19`. No external code is used.
- Claim status: observation for `cases.tsv` (interpreted target bytes) and for the reading of `0x2c70160`; inference where labelled.
- Scope included: `0x2c71eb0` from its entry to `0x2c72945`, where it leaves the EVM: the two switches, the two bucket guards and
  the calls of the builder `0x2c71250`.
- Scope excluded: the builder, the rest of `0x2c71eb0` (FDE `..0x2c74a69`), the reported times, and the comparison of USDC
  in `0x2c70160`. No byte window is registered and no progress gate changes.

## Question

At which L1 blocks does #115 build a small and a big EVM block, and in which order?

## Method

`emulate.py` runs the target's bytes on an exchange with a block time, two guards and the switches. Python serves the builder,
which records its lane and the guards at the call, and the clock. The report of the time that a build took is
jumped over, by a change of the bytes in memory. Nothing is executed natively. `cases.tsv` holds 604 cases, 400 of them drawn:
220 build nothing, 161 a small block, 96 a big one, 126 both, and one panics.

## Observations

- `0x2c71eb0` has one caller, `0x22ede0b`, and builds only if `evm_enabled` (`+0x42ad`) is set. With `is_initialized` (`+0x37d8`) unset it panics.
- The time is that of the L1 block (`+0x60`) in milliseconds, and 0 before 1970.
- Each lane has a `bucket_guard`: `+0x3370` for the small blocks, `+0x3720` for the big ones (period, last bucket). A lane is due if
  time / period is above its last bucket, which then takes that value. Missed periods are not made up.
- The small lane comes first. The big lane's guard moves only after the small block is built.
- Static reading of `0x2c71250`: after each block it calls `0x2c70160`, which compares the USDC of both sides. Without a contract of
  token 0 it does nothing. With `evm_extra_wei_decimals` other than -2 it fails at once, which sets `ul` and so stops transfers of USDC.

## Implementation

`NodeEngine::apply_block` builds the due blocks after the actions, with the guards in `L1ToEvm`. The unit test replays every case. A test in
`tests/class_transfer.rs` applies signed `spotSend` actions and finds them in the EVM blocks of the same or a later L1 block.

## Reproduce

Python 3 with capstone 5.0.7, the pinned binary in `artifacts/node/115/hl-node`, Rust 1.95.0:

```sh
p=research/work-items/RE-011-i3918-evm-block-cadence
python3 -B $p/verify.py                                     # about 20 seconds
CARGO_TARGET_DIR=work/target cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml --lib l1_to_evm
CARGO_TARGET_DIR=work/target cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml --test class_transfer
(cd $p && sha256sum -c MANIFEST.sha256)
```

`verify.py` derives the table again and changes one byte of the target in six places. Five must change rows. The sixth
changes a flag of the report only and must change none.

## Limitations

- `hl-node` refuses an L1 block with a due EVM block if the contract of token 0 has -2 extra decimals, because the comparison of
  `0x2c70160` is not reconstructed.
- `hl-node` has no transactions for the pools and does not know the aligned tokens, so its blocks have only the queued rows.
- While `ul` is set, `0x2c71250` moves the USDC that a block sends to the L1 into `put` (`+0x3780`) instead of crediting it. `hl-node` has no `put`.
  Its run loop builds from empty pools, and the logs of system transactions do not reach the L1, so no such deposit arises yet. It must be added before the pools are filled.
- A period of 0 divides by zero in #115; `hl-node` builds no block then.
- An L1 block without actions carries no time in `hl-node` and builds nothing; #115 has a time for each block.
- Inference: the caller runs this after the actions of the block. The file name of the builder, `end_block.rs`, says so;
  the order inside the caller was not traced.

Earlier readings of the same path: `RE-010-node115-end-block-caller` and `RE-010-node115-exchange-transitions`.

Next question: what are the terms of `0x2c70160`? Static reading, not run: it adds the USDC of the system address of token 0 and
two amounts that it reads from the EVM (`0x29a9e60` or `0x29aa110`), and subtracts `+0x4268`, the sum of `put`, the sends passed by the
caller, the result of the call through `0x64e7eb0` and 100 times the queued USDC rows. A result below 0 sets `ul`; a higher one than before goes to `ub` (`+0x37b8`).
