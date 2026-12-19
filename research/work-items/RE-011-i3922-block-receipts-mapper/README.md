# RE-011 · #3922 · `eth_getBlockReceipts`: what the per-transaction mapper hands the receipt assembler

- Component ID: `evm-rpc`
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit / reference commit: none.
- Claim status: observation for the data flow (register and stack moves, call edges, FDE
  extents, the constant); inference for the field labels of the block record (marked).
- Scope included and excluded: the `eth_getBlockReceipts` handler body `0x2a238e0`
  (FDE `..0x2a2487f`) from the block record copies to the collect call `0x2a24349`, and the
  iterator `next` `0x294cfc0` (FDE `..0x294d432`) up to its call of the assembler slot
  `0x64e2248`. Excluded: the store read that produces the block record, the error/residual path,
  and byte matching (the plumbing `0x2784a20`, `0x231c200` and the iterator shape are byte-matched
  in RE-011-i3922-receipt-projection; this packet adds what the six captured pointers point at and
  which metadata word each fills). Nothing is executed; no byte window.

Question (left open by RE-011-i3922-receipt-logs and RE-011-i3922-receipt-effective-price): what
does the `eth_getBlockReceipts` mapper `0x294cfc0` pass to the assembler `0x171f7e0` as the
transaction index, block locator, base fee and receipt rows?

## Reproduce

From the repository root, Linux x86-64, Python 3.12.3, LLVM 18.1.3 `llvm-objdump`,
rustc/cargo 1.95.0.

```sh
d=research/work-items/RE-011-i3922-block-receipts-mapper
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 -B "$d/verify.py"              # 90 static checks
CARGO_TARGET_DIR=work/target cargo +1.95.0 test --offline --locked \
    --manifest-path src/evm-rpc/Cargo.toml --test receipt_logs_115
python3 -B "$d/rust_mutations.py"      # 5 Rust mutations, each must fail the new test
```

## Evidence

- Change types: non-ui
- Runtime logs: [offline.log](offline.log) (tool versions, digests, verifier output, the Rust
  test and mutation results). No target execution.
- Test results: `verify.py` 90 static checks (5 FDE extents, 4 call edges, the slot call, the
  `Option` niche constant and 79 instruction lines); `receipt_logs_115` gains
  `block_receipts_take_the_block_locator_and_position`; 5 Rust mutations each fail it.
- Proof of change: before this change the Rust `eth_getBlockReceipts` used each stored receipt's
  own `tx_index`, `block_number` and `block_hash`.

### Static observations (ELF virtual addresses)

1. Call chain. Handler `0x2a238e0` calls `0x2784a20` at `0x2a24349` (collect into a `Result`);
   that calls `0x231c200` at `0x2784aa7` (the `Vec` collector), which calls `0x294cfc0` at
   `0x231c228` and `0x231c407`; `0x294cfc0` calls `*0x64e2248` (RELATIVE `0x171f7e0`, the receipt
   assembler) at `0x294d1dd`.
2. Block record. The handler reads a 0x378-byte record at `0xb60(%rsp)` (copied whole at
   `0x2a241f6`): `+0x220` to `0x48(%rsp)` (`0x2a24126`), `+0x00` (16 bytes) to `0x240`
   (`0x2a24133`), `+0x309..+0x329` (32 bytes) to `0x380` after the tag test `+0x300 == 2`
   (`0x2a24143..0x2a2416d`), `+0x20` (16 bytes) to `0x250` (`0x2a24175`), `+0x238` to `0x50`
   (`0x2a24185`), and its `Vec` at `+0x330` (stride `0x150`, `0x2a2427f`) as the transactions
   (`0x2a241fc..0x2a24277`). The receipt rows are the `Vec` at `0x18(%rsp)` that `0x231d650`
   (`0x2a241d9`) builds from the 40-byte rows at `0x30(%rsp)`.
3. Iterator (`0x780(%rsp)`, `0x2a242ab..0x2a24331`): `+0x00..+0x18` the transactions
   `IntoIter`; `+0x20`/`+0x28` the receipt rows' current and end pointers (stride `0x28`);
   `+0x40` the enumerate count, 0; `+0x48` → `0x380` (block hash), `+0x50` → `0x48` (record
   `+0x220`), `+0x58` → `0x240` (record `+0x00`), `+0x60` → `0x250` (record `+0x20`), `+0x68` →
   `0x50` (record `+0x238`), `+0x70` → the receipt rows `Vec` at `0x18`.
4. `next` `0x294cfc0`: ends when the transactions are exhausted (`0x294cfef`) or a transaction's
   first 16 bytes equal `05 00…` (`0x4507f0`, the `Option` niche past tags 0–4, `0x294d06f`), or
   the receipt rows are exhausted (`0x294d0c3`, the zip). Otherwise it builds the metadata at
   `0x90(%rsp)`: `+0x00` 16 bytes through `+0x58`, `+0x10` 16 bytes through `+0x60`, `+0x20` the
   transaction hash (`0x22da790`, `0x294d0ff`), `+0x40` the count (`0x294d10e`/`0x294d14b`),
   `+0x48` 32 bytes through `+0x48`, `+0x68` through `+0x50`, `+0x70` through `+0x68`; the rows
   argument (`%r8`/`%r9`) is the pointer and length of the `Vec` through `+0x70`
   (`0x294d1bf`/`0x294d1c3`). It writes `count + 1` back to `+0x40` (`0x294d2a7`) and advances the
   receipt pointer by `0x28` (`0x294d0ce`).

Inference (labels): the record is the block (header, then the body's transactions at `+0x330`),
so the mapper passes index = position in the block, block hash, block number (`+0x220`), base
fee (`+0x00`), excess blob gas (`+0x20`), timestamp (`+0x238`) and all of the block's receipt
rows. The same record offsets appear in the `eth_getTransactionReceipt` poll
(RE-011-i3922-receipt-effective-price, observation 4), and `+0x220`/`+0x228`/`+0x230`/`+0x238`
follow alloy's header order (number, gas limit, gas used, timestamp; the fee-history body reads
`+0x228`/`+0x230` as gas limit/used, RE-011-node115-fee-history-block-entries).

Consequence for replies: each `eth_getBlockReceipts` element is the assembler's output for
metadata (position, block locator, block base fee) and the block's full row list, exactly the
inputs the interpreted vectors of RE-011-i3922-receipt-logs (`block-of-three`, indexes 0, 1, 2)
and RE-011-i3922-receipt-effective-price use.

## Implementation and comparison

`src/evm-rpc/src/handlers.rs`, `eth_getBlockReceipts`: the block's transaction hashes are
enumerated from 0 and each stored receipt is assembled with `tx_hash` = the transaction hash, `block_hash`/`block_number` = the
block's, `tx_index` = the position (`receipt_reply`, whose rows and base fee already come from the
stored block). `tests/receipt_logs_115.rs::block_receipts_take_the_block_locator_and_position`
stores the `block-of-three` receipts with wrong `tx_index` (`0xdead + i`), `block_number`
(`0xdead`) and `block_hash` (`0xee…`) and requires the #115 reply of all three byte for byte.
[rust_mutations.py](rust_mutations.py): using the stored receipt, its index, its number or its
hash, or counting from 1, each fails the test.

Assumption, not observed: in the Rust store a block's receipts are looked up by transaction hash.
A transaction without a stored receipt has no #115 counterpart (#115 zips the block's parallel
transaction and receipt lists); it is skipped and the other receipts keep their block position,
which keeps the existing `block_array_commas` behaviour (one element, no leading comma).

## Results and limitations

- Answered: the mapper's metadata index is the enumerate position from 0; block hash, number,
  base fee, excess blob gas and timestamp come from the block record through the handler's
  pointers; the rows are the block's whole receipt list, the one being zipped.
- Implemented: the Rust `eth_getBlockReceipts` takes the locator from the block and the position.
- Not established: the store read that yields the block record and its error path; the
  residual/error reply of the collect (`0x2784a20`); an interpreted run of `0x294cfc0` itself
  (the data flow is static).
- No byte window and no gate change.

Next question: which store read fills the 0x378-byte record in the handler and the poll, and
does the poll's transaction index (`0x1b0(%rbx)`) come from the same transaction lookup that
the Rust store keys by hash?
