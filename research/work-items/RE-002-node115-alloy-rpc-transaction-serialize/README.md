# alloy-rpc-types-eth Transaction serialize (0x22e0590) in node #115

Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Allocated to node-runtime part p01 (#3927) by address; the code is alloy, so the window is
tagged `vendored-crates:alloy_rpc_types_eth` (research owner: foundation). No first-party credit.

## Result

One function of node #115, `0x22e0590..0x22e084c` (700 bytes), equals
`<alloy_rpc_types_eth::Transaction<TxEnvelope> as Serialize>::serialize::<&mut serde_json::Serializer<&mut BoundedWriter>>`
of this build at the same length, outside its 8 relocation fields (32 bytes). This is a body match
with checked references, not a link. `verify.py` resolves the 8 fields against the target:

| result | fields | what |
|---|---:|---|
| equal | 2 | `TransactionSerdeHelper<EthereumTxEnvelope<TxEip4844Variant>>::serialize` at 0x299df00 (already registered by RE-011-i3922-evm-rpc-server-macro), `panic_in_cleanup` GOT slot |
| differs | 3 | `EthereumTxEnvelope::clone` at 0x22b32a0 (1,525 bytes in the target, 6,251 here) and two calls of `drop_in_place::<EthereumTxEnvelope>` at 0x23012b0 |
| open | 3 | two `memcpy` GOT slots, `_Unwind_Resume` |

Observed: the target body calls the clone (rsi = self+0x50, the `inner: Recovered<T>` field), then the
helper serializer, then the envelope drop on both the normal and the unwind path. Our build does the same.

## Build

The harness is the RE-011 one (`jsonrpsee` 0.26.1 `#[rpc(server)]` trait over alloy-rpc-types-eth 2.1.1,
serde 1.0.229, serde_json 1.0.152, rustc 1.95.0, ThinLTO, overflow checks) with three changes:

* `alloy-consensus = "=2.1.1"` as a direct dependency (already in the lock) and
  `codegen-units = 8` for the harness crate only (dependencies keep 16).
* `clone_inner`: a second, never-inlined user of `Recovered<TxEnvelope>::clone`. The derived clone is
  `#[inline]`, so each codegen unit gets its own copy; with one user it is inlined into `Transaction::serialize`.
  In the target the clone has two callers (0x22d9dbf in a rayon collect, and this function).
* `mod ctx`: never-inlined drop users of `TxEnvelope` and of each transaction variant, so that the envelope
  drop stays out of line as in the target (it has 7 callers there).

These are context functions that stand in for the rest of the node crate; they are not claimed to exist in
node #115 in this form. `offline.log` lists the sizes at the earlier stages (unchanged harness 7,390 bytes;
with only `clone_inner` 1,103 bytes at 16 CGU and 692 bytes at 8 CGU) and the full codegen-units sweep.

## Reproduce

```
P=research/work-items/RE-002-node115-alloy-rpc-transaction-serialize
sh $P/build.sh NEW_DIRECTORY
PYTHONPATH=$P python3 $P/extract.py "NEW_DIRECTORY/target/release/deps/evm_rpc_api-*.rcgu.o" OUT 0x22e0590
python3 $P/verify.py
```

Run from the repository root. Two builds in different directories gave identical `objects.bin` and
`objects.json` (hashes in `offline.log`). `verify.py` needs no build; its two controls (one code byte
changed; the equal helper call repointed at a data object) each lose the function.
`extract.py`, `link.py` and `target.py` are copied unchanged from RE-011; `verify.py` differs only in `controls`.

## Not matched

* `0x22e0850` (729 bytes), `<FeeHistory as Serialize>::serialize` into the same writer (field names
  baseFeePerGas, gasUsedRatio, baseFeePerBlobGas, blobGasUsedRatio, oldestBlock, reward): this build gives 437 bytes.
* `0x22b32a0` (1,525 bytes), the envelope clone: 6,251 bytes here (variant clones inlined).
