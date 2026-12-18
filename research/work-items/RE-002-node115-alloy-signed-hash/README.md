# OnceLock initializers of alloy-consensus Signed<T>::hash in node #115

Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

## Result

Four complete FDEs, 356 bytes, match outside their relocation fields. 311 bytes are raw-equal.

| Start | Bytes | Transaction type |
|---|---:|---|
| 0x22f36d0 | 96 | Signed<TxEip4844Variant> |
| 0x22f93f0 | 96 | Signed<TxEip4844Variant> |
| 0x4350270 | 82 | Signed<TxEip7702> |
| 0x43543c0 | 82 | Signed<TxEip7702> |

Each is the std Once::call_once_force closure that runs the initializer of the hash cell in
Signed<T>::hash of alloy-consensus 2.1.1: `self.tx.tx_hash(&self.signature)`, with TxHashable::tx_hash inlined.
The EIP-7702 copies pass the signature at offset 0xc0 and the type byte 4. The EIP-4844 copies pick the
inner transaction by the variant tag (2 for a plain TxEip4844) and pass the signature at offset 0x120.

## Method and limits

The probe hashes both signed types through Signed::hash, and also calls RlpEcdsaEncodableTx::tx_hash_with_type
directly, with the type byte from black_box for EIP-7702 and the literal 3 for EIP-4844. [census.py](census.py)
uses the comparison of RE-002-node115-std-env-process-probe. Extents are complete FDEs and lengths are equal.
Every byte outside the four-byte relocation fields is equal. The records use the one-codegen-unit build.

- Relocation fields are masked. The callees, 0x4329a20 and 0x2987e90, are not compared here.
- Scratch builds, summarized in offline.log and not replayed by build.sh, show what the direct calls do.
  Without them the closures do not inline tx_hash (77 bytes each). With the type byte for EIP-4844 hidden by
  black_box the EIP-4844 closure passes it as an argument (101 bytes). The direct calls stand in for other
  callers of the same hash functions in the node, such as the reth-ethereum-primitives code at 0x3ef3cc0
  that calls 0x4329a20. They are not recovered node code.
- The EIP-4844 form also needs one or two codegen units. With 3 or 16 it is 101 bytes.
- No component gate changes. alloy-consensus is MIT OR Apache-2.0. The probe and tools are MIT.

## Replay

Linux x86-64, Python 3.12, rustc 1.95.0. The build fetches the crates pinned in Cargo.lock. No captured code runs.

```sh
export PYTHONDONTWRITEBYTECODE=1
p=research/work-items/RE-002-node115-alloy-signed-hash
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/census.py"
python3 -m unittest tests/test_alloy_signed_hash_115.py -v
bash "$p/build.sh" work/a && bash "$p/build.sh" work/b
python3 "$p/census.py" --write work/a work/b
```

Results are in [offline.log](offline.log).
