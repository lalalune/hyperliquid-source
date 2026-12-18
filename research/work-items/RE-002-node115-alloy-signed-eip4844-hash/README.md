# OnceLock initializers of alloy-consensus Signed<TxEip4844>::hash in node #115 (tx_hash not inlined)

Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Issue #11390.

## Result

Eight complete FDEs of 77 bytes, 616 bytes in all, match outside their relocation fields. 530 bytes are raw-equal.

| Start | Callee (tx_hash body) |
|---|---|
| 0x17575a0, 0x17578a0 | 0x1717300 (1,232 B) |
| 0x176cf10, 0x176d410 | 0x176f0b0 (1,254 B) |
| 0x22f3730, 0x22f94a0 | 0x2987e90 (1,386 B) |
| 0x5b08420, 0x5b09b80 | 0x59fad40 (1,386 B) |

Each is the std Once::call_once_force closure that runs the initializer of the hash cell in
Signed<TxEip4844>::hash of alloy-consensus 2.1.1. Unlike RE-002-node115-alloy-signed-hash, the closure
does not inline tx_hash: it takes the Option of the captured reference (unwrap_failed on None), passes
the signature at offset 0xd0 and stores the 32-byte result.

Observed in the node: all four callees call the TxEip4844 RlpEcdsaEncodableTx helpers (0x142b800, 0x142aee0) and
sha3-asm Keccak. That ties the type. The four callee bodies differ from each other and are not compared here.

## Method and limits

- The probe calls Signed<TxEip4844>::hash and also calls TxHashable::tx_hash directly. With only the
  OnceLock caller, tx_hash is inlined and the closure is 1,217 bytes (scratch build in offline.log).
  The direct call is a build device standing in for the node's other callers; it is not recovered node code.
- One codegen unit gives 77 bytes; sixteen give 82 bytes (offline.log). census.py compares the
  one-unit build, reusing the comparison of RE-002-node115-alloy-signed-hash.
- Relocation fields are masked; the callees are not compared.
- Six of the eight extents were registered as unmatched same-extent candidates of
  RE-002-i3929-harness-same-extent-census (node115-i3929-hse-*). Those rows are superseded by these
  windows; that packet test allows superseded unmatched records. 0x5b08420 and 0x5b09b80 are newly registered.
- Owner: alloy-consensus (dependency vendored-crates), MIT OR Apache-2.0. The probe and tools are MIT.
  No component gate changes.

## Replay

Linux x86-64, Python 3.12, rustc 1.95.0. The build fetches the crates pinned in Cargo.lock. No captured code runs.

```sh
export PYTHONDONTWRITEBYTECODE=1
p=research/work-items/RE-002-node115-alloy-signed-eip4844-hash
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/census.py"
python3 -m unittest tests/test_alloy_signed_eip4844_hash_115.py -v
bash "$p/build.sh" work/a && bash "$p/build.sh" work/b
python3 "$p/census.py" --write work/a work/b
```

Results are in offline.log.
