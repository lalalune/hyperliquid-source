# RE-011 · HyperEVM checkpoint decoders (#3918)

Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
MessagePack decoders of the EVM state: transaction, block and header wire
records, the two block building contexts, and the Core-to-EVM transfer queues.
Checked with `census.py` of RE-008-alt-state-decoders.

## Observations

Type names are the serde names in #115 unless listed under limits. Field order
was read from each decoder's key jump table and duplicate-field arms.

| Record | Fields in order |
|---|---|
| `HyperEvm` | `state2: EvmState`, `latest_block2`, `small_block_context`, `big_block_context: BuildBlockContext`, `is_initialized: bool`, `l1_to_evm_native_token_queue: Vec<L1ToEvmNativeTokenTransfer>`, `l1_to_evm_erc20_queue: Vec<L1ToEvmErc20Transfer>`, `l1_transfers_enabled: bool`, `disabled_core_writer_actions: BTreeSet<(u8, usize)>`, `put: L1Map<User, Wei>`, `ul: bool`, `ub: U256`, `ft: VecDeque<L1ToEvmErc20Transfer>`, `mrb: Option<u64>`, `dt: bool` |
| `BuildBlockContext` | `mempool: Mempool`, `bucket_guard: BucketGuard`, `latest_block: Option<EvmBlock>` |
| `Mempool` | `address_to_txs: L1Map<Address, Vec<(Time, TransactionSigned)>>`, `len: usize` |
| `BucketGuard` | `last_bucket: u64`, `bucket_millis: NonZeroU64` |
| `EvmBlockWire` | enum with the single variant `Reth115(SealedBlockWire)` |
| `SealedBlockWire`, `SealedHeaderWire` | `header: SealedHeaderWire`, `body: BlockBodyWire`; `hash`, `header: Header` |
| `BlockBodyWire` | `transactions: Vec<TransactionSignedWire>`, `ommers: Vec<Header>`, `withdrawals: Option<Withdrawals>` |
| `TransactionSignedWire` | `signature`, `transaction: TransactionWire` |
| `TxLegacyWire`, `TxEip2930Wire`, `TxEip1559Wire`, `TxEip4844Wire`, `TxEip7702Wire` | Ethereum JSON names, integers as fixed-width big-endian bytes; `gas` also accepts `gasLimit` |
| `SignedAuthorizationWire` | `chainId: U256`, `address`, `nonce`, `yParity: u8`, `r`, `s: U256` |
| signature | `r`, `s: U256`, `yParity: Option<U64>`, `v: Option<U64>` |
| `L1ToEvmErc20Transfer` | `token: u64`, `system_address`, `contract: Address`, `wei: U256`, `user: Address`, `send_to_evm_data: Option<SendToEvmData>` |
| `SendToEvmData` | `destination_recipient: B256`, `destination_chain_id: DestinationChainId(u32)`, `gas_limit: u64`, `nonce: Nonce(u64)`, `data: Bytes` |

* A checkpoint without a block context gets an empty mempool and a guard of
  2,000 ms for small blocks (0x434b9a0) and 60,000 ms for big blocks
  (0x434b950). The first bucket is the one that starts exactly one year after
  the epoch: 15,768,000 and 525,600.
* `bucket_millis` may not be zero: the sequence decoder reports "invalid value"
  (0x1810f20+0xc5).
* Transactions and blocks are decoded as wire records and then converted.
  The block conversion 0x41d5d90 can fail, the transaction conversion
  0x176d6c0 cannot.
* The mempool tuple is `(Time, transaction)`, 352 bytes; the converted
  transaction is an envelope of `{tx, signature, hash}` per type with a lazily
  set hash (drop glue 0x18a8cd0).

## Comparison

<!-- table -->
| Attribution | Windows | Bytes | Raw-equal bytes |
|---|---:|---:|---:|
| evm | 48 | 365,535 | 343,878 |
| vendored-crates | 311 | 283,760 | 265,827 |
| rust-core | 143 | 46,246 | 42,267 |
| foundation | 14 | 26,413 | 24,858 |
| rust-alloc | 57 | 26,235 | 24,521 |
| Total | 573 | 748,189 | 701,351 |
<!-- /table -->

The transaction decoders occur three times with different inlining. The
harness reproduces each copy with a build option: default, `wire-only`
(without the node-side records) and `bytes-seq` (with a second caller of the
byte-buffer visitor).

## Inference and limits

* `Header`, `Withdrawal`, `AccessListItem`, the fixed-size integers, byte arrays
  and `Bytes` are types of published Ethereum crates. They are rewritten here
  from their public behaviour, not copied, and carry the dependency tag.
* The signature record and the converted types have no serde name in #115;
  their names are ours. `evm_db` is an enum with one fieldless
  variant, which we take to be `NoEvmDb`; the variant name is not confirmed.
* Built but not equal, so not registered: `HyperEvm` (16,968 against 16,811
  bytes), `EvmState` (5,359 against 5,321) and the map decoder of
  `L1ToEvmErc20Transfer` (11,449 against 11,439). Their field tables come from
  the target's jump tables and calls.
* The two conversions are stand-ins and not registered. What they
  compute, including the transaction hash, is not reconstructed.
* `harness/p`, the stand-in for the Ethereum primitive types, is the one harness
  crate that contains `unsafe` code: the big-endian limb read of the integers
  and the shared-buffer vtable of `Bytes`. Every other crate forbids it, and
  the test fails if that set changes.
* `harness/l/src/state.rs` repeats the state records of
  RE-008-alt-vote-trackers, because they decide which helpers stay out of line.
* Relocation fields stay masked. No gate changes.

## Replay from the repository root

```sh
p=research/work-items/RE-011-alt-evm-decoders
export CARGO_TARGET_DIR=$PWD/work/target-alt-evm RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0"
for f in "" "--features wire-only" "--features bytes-seq"; do
  (cd $p/harness && cargo +1.95.0 build --release --offline --locked $f)
done
python3 research/work-items/RE-008-alt-state-decoders/census.py --packet $p --verify --rebuild $CARGO_TARGET_DIR/release/deps
python3 -B -m unittest -v tests/test_alt_state_decoders_115.py
```

No captured program is executed.
