# RE-001: node 115 alloy SignedAuthorization map reader with alloy-serde 2.1.1 (rust-core part 02, #11390)

Target: Linux x86-64 hl-node 115, sha256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static only: the captured binary is read, never executed. Every number below is in [offline.log](offline.log) or
[census.json](census.json).

## Question

The rust-core part 02 list holds five uncompared serde_json map readers at 0x1e24360..0x1e28e9d (1754, 1329, 3412,
1359 and 11373 bytes), next to the eth_call visitor of RE-011-i3922-eth-call-visitor. The RE-011 evm-rpc harness
(`RE-011-i3922-evm-rpc-server-macro`) pins alloy-rpc-types-eth 2.1.1 but resolves alloy-serde and alloy-tx-macros
to 2.6.1. Does pinning those two to 2.1.1 reproduce any of the five?

## Method

- `crate/src` is a byte-for-byte copy of the RE-011 evm-rpc server macro sources (`diff -r` in offline.log, exit 0).
  `crate/Cargo.toml` differs from RE-011 only in `alloy-serde = "=2.1.1"`; `Cargo.lock` also has alloy-tx-macros 2.1.1
  (`cargo update --precise`). Release profile as in RE-011: opt-level 3, overflow checks, ThinLTO, 16 codegen units,
  v0 mangling, `-C save-temps` (`build.sh`).
- `census.py` is the census of RE-001-node115-rust-core-p02-drops with two changes: alloy crate post-LTO objects are
  added to the object list, and ThinLTO bitcode inputs (also named `.rcgu.o` under save-temps) are skipped. It compares
  every post-ThinLTO function with every uncovered complete `.eh_frame` FDE of the same length and checks what each
  masked field refers to before it selects a window.
- `control.py` counts bytes outside relocation fields that differ from a #115 range, for a positive and a negative build.

## Observations

- 2 windows, 3885 bytes, 3563 raw-equal, equal outside their relocation fields; a second clean build gives the same
  bodies (`--verify --rebuild` in offline.log). One further same-length candidate failed the operand or attribution check and is not
  registered.
  - 0x1e24f80, 3412 bytes: `<&mut serde_json::Deserializer<StrRead> as Deserializer>::deserialize_map::<<SignedAuthorization
    as Deserialize>::deserialize::Helper::__Visitor>` (alloy-eip7702 0.6.3). 76 relocation fields.
  - 0x23523d0, 473 bytes: `Vec<Vec<Uint<128, 2>>> as SpecFromIter<..>` (alloc, collecting a nested ruint vector).
    Already registered by RE-002-i3906-u128-vec-vec-opt (`i3906-u128-vec-vec-opt-23523d0`, same body sha256
    f767fc81...), which landed first; the shard of this packet registers only 0x1e24f80 (3412 bytes, newly registered).
- Control: the same sources with the RE-011 lockfile (alloy-serde 2.6.1) give a 3412-byte SignedAuthorization reader
  that differs from 0x1e24f80 in 32 bytes outside the 76 relocation fields; the 2.1.1 build differs in 0.
- The 11373-byte TransactionRequest reader 0x1e26230 is still not reproduced: the longest TransactionRequest
  `deserialize_map` in this build is 11359 bytes. 0x1e24360, 0x1e24a40 and 0x1e25ce0 have no same-length function.

## Inference and limits

- #115 was most likely built against alloy-serde 2.1.x rather than 2.6.1 (one function decides it; other alloy-serde
  versions between were not tried). The RE-011 lockfile is not changed by this packet.
- Both windows are published-crate code (tags: `vendored-crates` and `rust-alloc`, research allocation `foundation`),
  no first-party credit. Relocation fields are masked; the census checks the class of each referent (function start,
  GOT slot, data) but callee identity is not proven. No gate changes.

## Reproduce

```sh
bash research/work-items/RE-001-node115-rust-core-p02-alloy-serde/build.sh work/p02-al-a
python3 research/work-items/RE-001-node115-rust-core-p02-alloy-serde/census.py --packet research/work-items/RE-001-node115-rust-core-p02-alloy-serde --verify --rebuild work/p02-al-a/release/deps
python3 tools/run_tests.py --only tests/test_node115_rust_core_p02_alloy_serde.py
```
