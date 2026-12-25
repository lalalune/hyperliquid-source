# RE-002 · alloy-trie HashBuilder::update with inlined proof retention, and the two block roots

- Component: foundation / vendored-crates (#11389)
- Target: Linux x86-64 hl-node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Status: observation (complete functions equal outside relocation fields); the caller types are an inference

Question: `0x430d990` (25,942 bytes) had no owner. Its only callers are `HashBuilder::root` (0x430d830) and
`HashBuilder::add_leaf` (0x4313ef0). Is it the fourth copy of `HashBuilder::update`, and what are the two uncompared
functions `0x43140f0` and `0x43144e0` that call `root` and `add_leaf`?

## Result

| VA | Bytes | Equal outside relocations | Function | Units |
|---|---:|---|---|---:|
| 0x430d990 | 25,942 | all | `alloy_trie::hash_builder::HashBuilder::update` (alloy-trie 0.9.5) | 4 |
| 0x43140f0 | 999 | all | `ordered_trie_root_with_encoder`, instance of `alloy_consensus::proofs::calculate_transaction_root::<EthereumTxEnvelope<TxEip4844>>` | 12 |
| 0x43144e0 | 3,482 | all | `ordered_trie_root_with_encoder`, instance of `EthereumReceipt::calculate_receipt_root_no_memo` | 5 |

30,423 bytes, 28,546 raw-equal before relocation (`offline.log`). Panic `Location`s, tables and constants agree at the
target operand. `records.json` lists all 489 operands.

## What decided the bytes

- The other three copies of `update` (21,668 bytes, RE-002-i3929-p01-alloy-trie-update) call `retain_leaf_proof`,
  `retain_branch_proof` and `retain_extension_proof`. This copy has them inlined and calls
  `ProofRetainer::retain_unchecked` directly. That needs `alloy_trie::hash_builder` and `alloy_trie::proof` in one codegen unit
  while hashbrown's `insert`, `RawVecInner::reserve` and `Vec::from_iter` stay in others.
- With only that, the build gave 25,924 bytes. One check was missing: the overflow test of `rlp_payload_length`
  (alloy-trie src/nodes/leaf.rs:139). It appears once the receipt root shares the program. The likely reason (inference) is
  that log data then reaches `<[u8] as Encodable>::length` with an unbounded length, so LLVM no longer knows its result range.
- `0x43144e0` panics at alloy-consensus src/receipt/receipt2.rs:88 and alloy-primitives src/log/mod.rs:205, and calls
  `Bloom::accrue_raw_log`. That selected `EthereumReceipt` with a computed bloom. `0x43140f0` calls
  `EthereumTxEnvelope<TxEip4844>::encode_2718` (0x3ef37d0).

`harness/src/main.rs` calls the two public functions from two places each, keeps `with_updates` reachable, and has a
`company` module with unrelated `HashMap` and `Vec` users. The company only sets the unit sizes. The three bodies
come from the same source at three unit counts. No single build gives all three. The node's real partition is not established.

## Reproduce

rustc 1.95.0, crates of `harness/Cargo.lock` in the cargo registry (`cargo fetch --locked` once):

```sh
p=research/work-items/RE-002-alloy-block-roots
(cd $p && sha256sum -c MANIFEST.sha256)
python3 -B $p/packet.py                           # offline replay, equals offline.log
python3 -B $p/packet.py --rebuild work/block-roots  # three fresh builds, bodies must be equal
```

The probe is compiled and read as object files. It, the node and the visor are never run.

## Limits and controls

- Callees with another size in the same build (recorded in `records.json`, shown in the labels): `retain_unchecked` 965
  against 825 bytes, `get_default` 686 against 650, `encode_2718` 1,162 against 254, `reserve` 127 against 142 (units 5 only),
  `HashBuilder::root` 340 against 342 (units 5 and 12). Except for the last, whose neighbour RE-002-i11389-alloy-trie-root
  matches, these are partition or feature differences in the callee and are not closed here.
- `HashBuilder<K>::root` 0x430d830 also comes out equal in the 4-unit build. It is already registered.
- `0x43140f0` also matches at 14 units and at the default count. Counts 6 to 10 give none of the three bodies.
- Four negative controls are refused: a flipped byte, the same with a corrected digest, a shortened extent, a changed constant.
- Unwind records are not compared here. No progress gate is requested.
