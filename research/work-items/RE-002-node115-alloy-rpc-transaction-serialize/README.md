# alloy-rpc-types-eth Transaction and FeeHistory serialize (0x22e0590, 0x22e0850) in node #115

Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Allocated to node-runtime part p01 (#3927) by address; the code is alloy, so both windows are
tagged `vendored-crates:alloy_rpc_types_eth` (research owner: foundation). No first-party credit.

## Result

Two functions of node #115 equal functions of this build at the same length, outside relocation fields:

| target | bytes | function | relocation fields |
|---|---:|---|---:|
| `0x22e0590` | 700 | `<alloy_rpc_types_eth::Transaction<TxEnvelope> as Serialize>::serialize::<&mut serde_json::Serializer<&mut BoundedWriter>>` | 8 |
| `0x22e0850` | 729 | `<alloy_rpc_types_eth::FeeHistory as Serialize>::serialize` into the same serializer | 19 |

This is a body match with checked references, not a link. `verify.py` resolves the 27 fields against the
target: 17 equal, 7 differs, 3 open (`offline.log`, `records.json`).

* Transaction: the call to `TransactionSerdeHelper<EthereumTxEnvelope<TxEip4844Variant>>::serialize` at 0x299df00
  (already registered by RE-011-i3922-evm-rpc-server-macro) and the `panic_in_cleanup` slot are equal. `EthereumTxEnvelope::clone`
  at 0x22b32a0 (1,525 bytes in the target, 6,251 here) and both calls of `drop_in_place::<EthereumTxEnvelope>` at 0x23012b0 differ
  (our callees compile to other bytes). Two `memcpy` slots and `_Unwind_Resume` are open.
  The target calls the clone with rsi = self+0x50 (the `inner: Recovered<T>` field), then the helper serializer,
  then the envelope drop on the normal and the unwind path; our build does the same.
* FeeHistory: all field-name strings (baseFeePerGas, gasUsedRatio, baseFeePerBlobGas, blobGasUsedRatio, oldestBlock),
  the io-error jump table, `drop_in_place::<io::Error>` 0x2308f50, the serde_json entry writers 0x25b8400, 0x25903d0,
  0x2338940, `SerializeMap::end` 0x2331790 and `RawVecInner::reserve` 0x2f1e460 are equal. The `Vec<f64>` entry writer
  0x25a0a10 (two calls) and the `std::io::Error::new` GOT slot differ. `BoundedWriter` `write_all` is inlined for the opening brace.

## Build

The harness is the RE-011 one (`jsonrpsee` 0.26.1 `#[rpc(server)]` trait over alloy-rpc-types-eth 2.1.1,
serde 1.0.229, serde_json 1.0.152, rustc 1.95.0, ThinLTO, overflow checks) with three changes:

* `alloy-consensus = "=2.1.1"` as a direct dependency (already in the lock) and
  `codegen-units = 5` for the harness crate only (dependencies keep 16).
* `clone_inner`: a second, never-inlined user of `Recovered<TxEnvelope>::clone`. The derived clone is
  `#[inline]`, so each codegen unit gets its own copy; with one user it is inlined into `Transaction::serialize`.
  In the target the clone has two callers (0x22d9dbf in a rayon collect, and this function).
* `mod ctx`: never-inlined drop users of `TxEnvelope` and of each transaction variant, so that the envelope
  drop stays out of line as in the target (it has 7 callers there), and `d_io`, which takes the address of
  `drop_in_place::<io::Error>` so that it is not argument-promoted inside the unit (the target passes it a stack address).

These are context functions that stand in for the rest of the node crate; they are not claimed to exist in
node #115 in this form. `offline.log` lists the sizes at the earlier stages (unchanged harness 7,390 bytes;
with only `clone_inner` 1,103 bytes at 16 CGU and 692 bytes at 8 CGU; FeeHistory 437 bytes at 16 CGU and 698 bytes at
5 CGU before `d_io`) and both codegen-units sweeps.

## Reproduce

```
P=research/work-items/RE-002-node115-alloy-rpc-transaction-serialize
sh $P/build.sh NEW_DIRECTORY
PYTHONPATH=$P python3 $P/extract.py "NEW_DIRECTORY/target/release/deps/evm_rpc_api-*.rcgu.o" OUT $(cat $P/addresses.txt)
python3 $P/verify.py
```

Run from the repository root. Two builds in different directories gave identical `objects.bin` and
`objects.json` (hashes in `offline.log`). `verify.py` needs no build; its two controls (one code byte
changed; an equal callee reference repointed at a data object) each lose a function.
`extract.py`, `link.py` and `target.py` are copied unchanged from RE-011; `verify.py` differs only in `controls`.

## Not matched

* `0x22b32a0` (1,525 bytes), the envelope clone: 6,251 bytes here (variant clones inlined).
* `0x25a0a10`, the `Vec<f64>` entry writer that FeeHistory calls: compiles to other bytes here (not examined).
