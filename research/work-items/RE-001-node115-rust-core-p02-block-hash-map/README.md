RE-001: node 115 BlockOverrides block_hash BTreeMap reader (rust-core part 02, #11390)
=====================================================================================

Target: Linux x86-64 hl-node 115, sha256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static only: the captured binary is read, never executed. Every number below is in [offline.log](offline.log)
(written by [run.sh](run.sh)) or [census.json](census.json).

Question
--------

RE-001-node115-rust-core-p02-state-override (the evm-rpc server trait in one binary crate) matched the two
StateOverride HashMap readers but built the `BTreeMap<u64, B256>` reader (`BlockOverrides.block_hash`) as an
1803-byte function, where #115 0x1e25ce0 is 1359 bytes. #115 calls three helpers that the build inlines:
`MapAccess::next_key_seed::has_next_key` (0x1db9350), `MapKey::deserialize_u64` (0x1dbe580) and
`IntoIter::dying_next` (0x2444fa0, inside an inlined 139-byte `BTreeMap::drop`, whose out-of-line copy 0x24738f0
also calls it). Which other users of those helpers reproduce the #115 body?

Method
------

- `crate/` is the state-override packet crate (`Cargo.lock` and `Cargo.toml` identical, `cmp` exit 0) with one module
  `other` added to `main.rs` (the `diff` in offline.log): three `BTreeMap<K, _>` JSON readers whose keys are derived
  newtypes over `u64` (more users of `MapKey::deserialize_u64` without sharing `next_key_seed::<PhantomData<u64>>`),
  and two functions that consume a `BTreeMap<u64, B256>` through `into_iter` (more users of
  `IntoIter<u64, B256>::dying_next`). Build settings are those of the state-override packet (`build.sh`).
- `control.sh` builds the same `main.rs` without the two `into_iter` users. `control.py` (copied from the
  state-override packet) counts bytes outside relocation fields that differ from #115 for every function of the
  given length.

Observations
------------

- 1 window, 0x1e25ce0..0x1e2622f, 1359 bytes, 1241 raw-equal, 31 relocation fields, 0 differing bytes outside
  them; a second clean build gives the same body (`--verify --rebuild`). Symbol:
  `<&mut serde_json::Deserializer<StrRead> as Deserializer>::deserialize_map` with the `MapVisitor<u64, B256>` of
  `BTreeMap`.
- In the build, `MapKey::deserialize_u64` (175 bytes), `IntoIter<u64, B256>::dying_next` (958 bytes) and
  `BTreeMap<u64, B256>::drop` (139 bytes, the length of #115 0x24738f0) are out of line.
- Control (no `into_iter` users): the reader is 1236 bytes (no function of length 1359; `control.py` prints nothing)
  and `BTreeMap<u64, B256>::drop` is 849 bytes with `dying_next` inlined.
- Earlier unpackaged probes (not in offline.log): the state-override build alone gives 1803 bytes; adding readers of
  `BTreeMap<u64, _>` with plain `u64` keys gives 1221 bytes (then `next_key_seed::<PhantomData<u64>>` is out of line,
  which #115 does not show).

Inference and limits
--------------------

- In #115 the unit holding this reader sees other users of `IntoIter<u64, B256>::dying_next` and of
  `MapKey<StrRead>::deserialize_u64` (0x1dbe580 has 17 direct callers in #115, 0x2444fa0 is a folded body with many
  callers). The `other` functions are stand-ins for those users; which node code they are is not shown.
- Published-crate code (tag `vendored-crates`, research allocation `foundation`): no first-party credit. Relocation
  fields are masked; the census checks the class of each referent, callee identity is not proven. No gate changes.

Reproduce
---------

```sh
bash research/work-items/RE-001-node115-rust-core-p02-block-hash-map/run.sh
python3 tools/run_tests.py --only tests/test_node115_rust_core_p02_block_hash_map.py
```
