# RE-001 · rust-core part 6: drop of a signed EIP-4844 typed transaction (0x3f2ed20)

Linux x86-64 node 115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static analysis only;
addresses are ELF virtual addresses, ends exclusive. Issue 11390.

## Result

One complete node 115 FDE, [0x3f2ed20, 0x3f2eee7), 455 bytes, is relocation-qualified against the rustc 1.95.0
post-ThinLTO function `core::ptr::drop_in_place::<alloy_consensus::Signed<EthereumTypedTransaction<TxEip4844>>>` built by
`build.sh` from the vendored alloy-consensus 2.1.1: 402 bytes raw-equal, every byte outside the relocation fields equal,
and every operand reaches a consistent node 115 target (`census.py`, `offline.log`). Registered in
`research/byte-windows/rust-core-p06-signed-typed-tx-drop.json` as foundation / vendored-crates (drop glue of a
published-crate type, as the Alloy windows of RE-002-node115-deps-wave-alloy-serde).

## Observations (from node 115)

* A jump table on the qword tag at +0 (0..4): Legacy (inline, `Bytes` input), Eip2930 and Eip4844 (inline access-list
  loops over 48-byte items freeing their 32-byte storage-key vectors), Eip1559 and Eip7702 out of line (calls to
  0x3f38da0 and 0x3f40950, already registered as node115-upper-twin-3f38da0 / -3f40950).
* The tail reads a dword at +0x148 and panics with the 0x79-byte std message "internal error: entered unreachable code:
  invalid Once state" for invalid states: the `OnceLock<B256>` hash cache of `Signed`.
* The `Bytes` input drop passes `&mut data` (the field address) to the vtable drop. That is bytes 1.11.1
  (`(self.vtable.drop)(&mut self.data, ..)`); bytes 1.12 passes the loaded value (`data_mut()`).

## Source and build devices

* `probe/src/lib.rs` takes the address of the drop glue of `Signed<EthereumTypedTransaction<TxEip4844>>` and of
  `Signed<EthereumTypedTransaction<TxEip4844Variant>>`, plus the part drops of TxEip2930, TxEip1559, TxLegacy and
  AccessList. Without the second `Signed` user the 4844/7702 drops were inlined and the glue grew to 742 bytes
  (earlier scratch build, not logged). These users are build devices; they make no claim about which code in the node
  holds the transactions (the only caller, 0x3ef3d40, is not identified).
* With bytes 1.12.2 the same probe gives a 429-byte function (0x1ad) that is not selected (logged negative control in
  `offline.log`); with bytes 1.11.1, the version shared-findings lists for node 115, it gives 455 bytes and matches.
* Unwind tables and the caller are not compared. No gate is requested.

## Reproduce

    research/work-items/RE-001-node115-rust-core-p06-signed-typed-tx-drop/build.sh $TMPDIR/stb
    python3 research/work-items/RE-001-node115-rust-core-p06-signed-typed-tx-drop/census.py --verify --rebuild $TMPDIR/stb/release/deps
