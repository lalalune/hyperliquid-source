# RE-002 · serde_json readers of an address set and of the log filter topics

- Component: foundation / vendored-crates (#11389)
- Target: Linux x86-64 hl-node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Status: observation (complete functions equal outside relocation fields); the element types are an inference

Question: `0x1e37200` and `0x1e3b3b0` carry serde_json panic locations and had no window. Which `deserialize_seq`
instances are they?

## Result

| VA | Bytes | Relocations | Compiled function |
|---|---:|---:|---|
| 0x1e37200 | 652 | 22 | `Deserializer<StrRead>::deserialize_seq` for `Vec<Option<ValueOrArray<Option<B256>>>>`, the topics of `alloy_rpc_types_eth::Filter` |
| 0x1e3b3b0 | 1,118 | 27 | `Deserializer<StrRead>::deserialize_seq` for `BTreeSet<Address>` |

1,770 bytes, all equal outside the relocation fields, 1,582 raw-equal (`offline.log`). Both come from one build of
`harness/` (rustc 1.95.0, ThinLTO, overflow checks, five codegen units for the probe crate). The panic locations at the target
operands are serde_json `src/read.rs:570:9` and `src/de.rs:1750:17`; the packet records those operands but does not compare them.

What decided the types: the element cleanup loop of `0x1e37200` steps 32 bytes, skips tags 0 and 2 and frees `33 * capacity`
bytes with alignment 1, which is a `Vec<Option<B256>>` inside an optional single-or-array value. `0x1e3b3b0` keeps 20-byte keys.
Any other 20-byte ordered key with the same reader would give the same bytes.

## Reproduce

Crates of `harness/Cargo.lock` in the cargo registry (`cargo fetch --locked` once):

```sh
p=research/work-items/RE-002-serde-json-collection-readers
(cd $p && sha256sum -c MANIFEST.sha256)
python3 -B $p/packet.py                             # offline replay, equals offline.log
python3 -B $p/packet.py --rebuild work/json-readers  # fresh build, bodies must be equal
```

The probe is compiled and read as object files. It, the node and the visor are never run.

## Limits, controls and negative results

- Callees with another size in this build: `peek_error` 207 against 102 bytes (both), `VecVisitor::visit_seq` 456 against 520
  (`0x1e37200`), `FixedBytes::deserialize` 1,578 against 1,719 (`0x1e3b3b0`). The callee partition is not reproduced.
- The type list of the probe only decides which readers share a unit. Other lists and unit counts give one of the two or none.
- Four damaged inputs are refused: a flipped byte, the same with a corrected digest, a shortened extent, a body at the wrong address.
- Not matched here, no window claimed: `0x1e24f80` (the `Helper` reader of alloy-eip7702 `SignedAuthorization`) reaches 3,412 of
  3,412 bytes with 32 differing bytes, all from the order of cold blocks; `0x1e24360` and `0x1e24a40` (account override map and
  `B256` map) are 16 bytes longer because foldhash's thread-local accessor stays out of line.
- No progress gate is requested.
