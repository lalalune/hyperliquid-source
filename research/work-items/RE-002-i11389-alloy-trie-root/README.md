# RE-002 #11389: alloy-trie 0.9.5 `HashBuilder::root` (0x430d830) as an internal function

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis plus rebuilds of published crates only. Nothing from the node is executed.

## Result

One new window: `0x430d830..0x430d986` (342 bytes, one complete `.eh_frame` FDE). It is
`alloy_trie::hash_builder::HashBuilder<K>::root` from alloy-trie 0.9.5, built from unmodified crate source with rustc
1.95.0, ThinLTO, overflow checks, `codegen-units = 2`. The compiled body is relocation-qualified against #115:
all 306 bytes outside the 9 relocation fields (36 bytes) are equal, and 311 of 342 bytes are raw-equal (`offline.log`).
Two fresh builds give the same body. The 9 fields name 8 distinct symbols, each resolving to one address in #115:
`HashBuilder::update`, `alloy_primitives::utils::keccak256`, `ProofRetainer::retain_unchecked`, two rodata
constants and three anonymous data objects. The values come from the comparison (`records.json`), not from a link.

Owner: published crate alloy-trie (dependency `vendored-crates:alloy-trie`). It is registered under `foundation` like the
already registered neighbours `0x4313ef0` (`HashBuilder::add_leaf`) and `0x4315280`
(`ProofRetainer::retain_unchecked`). The direct callers `0x43140f0` and `0x43144e0` are reached from first-party
code (`0x29a6b90`, `0x5601e50`, `0x5605ee0`). This is not first-party credit.

## What decided the bytes

- Observation: the only difference between the earlier best harness body (340 bytes, RE-002-i3929-alloy-trie-census
  setup) and #115 was a trailing `mov rax, rbx`. In #115, `root` does not return its sret pointer.
- Inference, confirmed by the build: LLVM drops the sret return only when `root` is internal to the codegen unit
  that holds every caller. `HashBuilder<K>::root` is generic, so it is instantiated in the user crate. The callers
  are two `ordered_trie_root_with_encoder` instances in the unit for `alloy_trie::root`. With one caller, `root` is
  inlined (a 1468-byte caller, not kept). With two callers in the same unit it stays out of line and loses the return.
- The harness (`harness/src/main.rs`) has two callers (`FixedBytes<32>` and `Vec<u8>` items with a function-pointer
  encoder) and two filler modules. The fillers move the partition so that `alloy_trie::hash_builder`, `alloy_trie::root` and
  `alloy_trie::proof` merge into one unit, while `alloy_primitives::keccak256` stays in the other. #115 calls
  keccak256 out of line at `0x467eee0`. The partition was designed with the RE-012 codegen-unit simulator. Its
  prediction is in `offline.log` and was only a diagnostic. The recipe is a plain release build.
- Negative control (`offline.log`): the same harness at `codegen-units = 16` gives no 342-byte body; the closest is 340 bytes.

The harness types and fillers are stand-ins. The first-party types the node uses to call `ordered_trie_root_with_encoder` are not
recovered. The two callers `0x43140f0` (999 bytes) and `0x43144e0` (3482 bytes) remain uncompared. The harness
callers are 1053 bytes and differ, because their encoders differ.

## Reproduce

```sh
p=research/work-items/RE-002-i11389-alloy-trie-root
d=x86_64-unknown-linux-gnu/release/deps
sh $p/build.sh "$TMPDIR/a"
sh $p/build.sh "$TMPDIR/b"
python3 -B $p/census.py --generate "$TMPDIR/a/$d" "$TMPDIR/b/$d"
python3 -B $p/census.py
python3 tools/run_tests.py --only tests/test_dep_alloy_trie_root_115.py
(cd $p && sha256sum -c MANIFEST.sha256)
```

`--generate` rewrites `bodies.bin`, `records.json` and the shard; the plain run checks the committed files offline.
The build needs the crates in `harness/Cargo.lock` in the local cargo registry (`cargo fetch --locked` once).
