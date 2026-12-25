# RE-011 #3922 · alloy transaction drop glue (0x1718b60, 0x171ab30)

Two complete .text FDEs of Linux x86-64 node #115
(SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301)
are rebuilt from a small Rust harness and compared with [verify.py](verify.py).

| Node 115 | Bytes | Rebuilt function | Raw-equal | Relocation fields | LSDA rows |
| --- | ---: | --- | ---: | ---: | ---: |
| 0x1718b60 | 264 | drop_in_place::<alloy_consensus::EthereumTxEnvelope<TxEip4844>> | 198 | 17 | 7 |
| 0x171ab30 | 379 | drop_in_place::<alloy_rpc_types_eth::Transaction> | 307 | 20 | 9 |

Result (see [offline.log](offline.log)): 2/2 windows relocation-qualified, 643 B, 505 B raw-equal,
37 relocation fields, 12 symbols to 12 destinations one-to-one, LSDA call sites equal, 0 bytes differ
outside relocation fields. The relocation fields are compared as zeroed compiler fields; the
destinations they would bind to are read from the node binary and must form a one-to-one map with the
compiler symbols (the same callee symbol never lands on two addresses, and no address takes two symbols).

## Observations

- 0x1718b60 switches on a u64 tag at +0 (jump table, 4 cases plus default). Legacy drops a
  bytes::Bytes through its vtable (call [vtable+0x20] with the address of the data word) and checks
  a futex Once state at +0x108; the EIP-4844 case calls 0x171ae10 (registered as
  drop_in_place::<TxEip4844>) and checks the state at +0x148. The other cases tail-jump to
  0x1718020, 0x1718120 and 0x1718220.
- 0x171ab30 is the same envelope drop at +0x50 inside a 0x230-byte element, with the 4844 case
  calling 0x171ae10 and 0x171b180 (registered as drop_in_place::<BlobTransactionSidecarVariant>).
  Its callers include 0x171b650 (registered as drop of Vec<alloy_rpc_types_eth::Transaction>, element 0x230)
  and 0x17187d0 (registered as drop of BlockTransactions<alloy_rpc_types_eth::Transaction>).
- The Once check panics with the std message invalid Once state (std/src/sys/sync/once/futex.rs):
  the OnceLock hash cache in Signed<T>.

## Inferences

- Versions: alloy-consensus, alloy-eips, alloy-rpc-types-eth and alloy-network-primitives 2.1.1
  (alloy 1.7.3 gives a 0x220-byte rpc Transaction, the node has 0x230); bytes 1.11.1 (bytes 1.12.x passes
  the AtomicPtr by value to the vtable drop, the node passes its address); alloy-tx-macros 2.1.1
  (2.9.1 does not compile against alloy-eips 2.1.1). Full lock in harness/Cargo.lock.
- The one-to-one symbol map names the callees: 0x1718020 = drop Signed<TxEip1559>,
  0x1718120 = drop Signed<TxEip2930>, 0x1718220 = drop Signed<TxEip7702>. These three windows are
  already registered (node115-i3929-hse-*); this packet does not register them again. The Signed<TxEip1559>
  and Signed<TxEip2930> drops have identical bytes, so only the call map tells them apart.
- Inlining: drop_in_place::<Transaction> stays out of line, with the envelope drop inlined, only when
  the EthereumTxEnvelope<TxEip4844Variant> drop has no other users. With direct users (Vec or Option of
  that envelope, or Recovered<TxEnvelope>) the envelope drop is out of line (369 B) and the Transaction
  drop is inlined into its callers. The harness therefore uses Transaction only through Vec, IntoIter,
  Option and BlockTransactions.

## Attribution

Both are compiler drop glue for upstream alloy types: dependency rust-core, as for the registered
neighbours 0x171ae10, 0x171b180 and 0x171b650. 0x171ab30 is registered under evm-rpc (the RPC
transaction response type; its callers drop RPC block and transaction lists). 0x1718b60 is registered
under foundation, the component of its registered callers 0x1718fc0 and 0x1719750 (Vec and IntoIter of a
0x150-byte element).

## Limits

- The application types that hold these values, and the remaining callers 0x171fb30 and 0x1720370
  (unowned in owners.tsv), are not reconstructed.
- The harness is a type witness: it reproduces the drop glue of the upstream types, not first-party code.

## Reproduce

    python3 verify.py                    (committed bodies against the target ELF)
    python3 verify.py --self-test        (plus 5 negative controls)
    python3 verify.py --rebuild --target-dir DIR   (rebuild harness/ with cargo +1.95.0, crates from the cargo cache)
