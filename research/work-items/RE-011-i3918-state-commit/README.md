# RE-011-i3918-state-commit: the state commit and its three hashes, #115 against `src/evm`

- Component ID: `evm` ([#3918](https://github.com/lalalune/hyperliquid-source/issues/3918)).
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
- Source commit / reference commit: based on `origin/main` `b2feeec38f`. No external code is used.
- Claim status: observation for `observations.txt` and `commits.txt`; inference where labelled.
- Scope included: `0x38c3240` after each transaction, with everything it calls above the database: the account writer
  `0x38c2a40`, the changes of a row (`0x3c28d80`, `0x3c28a90`, `0x3c287d0`), its removal (`0x3c27ba0`, `0x3c27a20`), the removal
  of all slots of an address (`0x3c27d10`), the element encoders and the BLAKE3 expansion `0x36c6100`.
- Scope excluded: the database below, its write batches and failures, the checkpoint file `lt_hashes.json`, and who
  compares the hashes between nodes. No byte window is registered and no progress gate changes.

## Question

What does #115 store and delete when a transaction ends, and does `src/evm` get the same hashes of accounts, contracts
and storage?

## Method

[The transaction packet](../RE-011-i3918-transaction-execution/README.md) answered the commit in Python. `commit.py`
takes that hook out, so the target's own commit runs in the interpreter, and answers nine database calls below it
in Python (table `HOOKS`). The starting rows are written through the target's own change functions, so the hashes start
right too. Nothing is executed natively.

`commits.txt` holds 350 cases with 477 transactions (15 cases of its own, all 185 written ones of that packet and 150 drawn programs) in the line format of `cases.txt`. An `h` line gives, before the first and after every
transaction, the elements, their bytes and the SHA-256 of the 1,024 lanes for each of the three hashes.
`state_hashes_match_115` in `src/evm/tests/transaction_execution_115.rs` replays all of it and compares results, state and hashes.

## Observations

| Table, offset in the EVM state | Element | Bytes |
| --- | --- | --- |
| accounts, 0 | address, balance (32, big-endian), nonce (8, big-endian), code hash | 92 |
| contracts, `0x908` | code hash, code | 32 + length |
| storage, `0x1210` | address, slot (32, big-endian), value (32, big-endian) | 84 |

- Each table has its lanes at `+0xf8`, the number of elements at `+0x8f8` and their bytes at `+0x900`. A changed row takes its old
  element out and puts the new one in.
- An account without code is hashed with the Keccak-256 of nothing, not with zeros.
- Code is stored once per hash and never removed, also when its only account destroys itself.
- **An emptied account loses its slots too.** `0x38c2a40` compares nonce, balance and code hash with the empty account and
  then calls `0x3c27ba0` for the record (`0x38c2d1b`) and `0x3c27d10` with the 20 address bytes as prefix (`0x38c2d49`). It does
  so for every touched empty account, also one that never had a record. An address that differs in the last byte only
  keeps its slots.
- An empty account that is only read is not touched and changes nothing.

**Correction.** The transaction packet said that an emptied account keeps its slots, and `src/evm` was changed to that. It
was read from `0x38c2d1b` alone; the second call is 46 bytes further. No case there had an emptied account with slots, so the
replay could not show it. The hook, that README, `src/evm` and two tests of STATICCALL are corrected here.

**Changed in `src/evm`.** `EvmStateAdapter` keeps `lt_hashes` up to date with every change; before, they stayed zero. The field is
now private and read through `lt_hashes()`. `hl-node` does not store them and computes them again when it loads a state.

## Reproduce

Python 3 with capstone 5.0.7, the pinned binary in `artifacts/node/115/hl-node`, Rust 1.95.0:

```sh
p=research/work-items/RE-011-i3918-state-commit
python3 -B $p/verify.py | diff -u $p/observations.txt -     # about 10 minutes, one core
CARGO_TARGET_DIR=work/target cargo test --offline --locked --manifest-path src/evm/Cargo.toml --test transaction_execution_115
(cd $p && sha256sum -c MANIFEST.sha256)
```

`verify.py` changes one byte of the target in five places; each change must alter a case. `mutate.py` puts six faults into `src/evm`.

## Limitations

- A slot can only remain under an address without an account if something wrote it there. Those starting states are
  made up; whether the live state has one is unknown.
- The database never fails here. What #115 does after a failed write is not covered.
- `src/evm` holds balances in 128 bits, #115 in 256.
- `cpuid` reports no optional feature, so only the BLAKE3 code for plain x86-64 (SSE2) ran.
- `src/hl-node/src/checkpoint_root/evm_db_lt_hashes.rs` rebuilds the same three hashes from a stored database, with the same
  elements. The hashes kept here are not yet given to that state root.
- Nothing compares `hl-node`'s hashes with those of a real checkpoint: no such state is available.

Next question: which L1 actions fill the native and ERC-20 queues of
[the system transactions](../RE-011-i3918-system-transactions/README.md), and with which gas for `coreReceiveWithData`?
