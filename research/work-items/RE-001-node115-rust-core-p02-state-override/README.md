RE-001: node 115 state-override HashMap readers (rust-core part 02, #11390)
==========================================================================

Target: Linux x86-64 hl-node 115, sha256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static only: the captured binary is read, never executed. Every number below is in [offline.log](offline.log)
(written by [run.sh](run.sh)) or [census.json](census.json).

Question
--------

RE-001-node115-rust-core-p02-alloy-serde (alloy-serde 2.1.1, library crate + binary crate) left the two foldhash
HashMap readers of the eth_call state override, 0x1e24360 (1754 bytes) and 0x1e24a40 (1329 bytes), unmatched: its
build passes an extra Fallibility argument to `RawTableInner::fallible_with_capacity`. Does the same code compiled
as one binary crate reproduce them?

Method
------

- `crate/src/main.rs` is the alloy-serde packet `crate/src/lib.rs` followed by its `crate/src/main.rs`, without the
  `use evm_rpc_api::*;` line and with the first `//!` turned into `//` (the `cat | grep | sed | cmp` step in
  offline.log, exit 0): the evm-rpc server macro sources of RE-011 in a single binary crate.
- `crate/Cargo.lock` equals the alloy-serde packet lockfile (`cmp`, exit 0). `crate/Cargo.toml` adds only
  `[profile.release.package.foldhash] codegen-units = 1` (`diff` in offline.log). Release profile: opt-level 3,
  overflow checks, ThinLTO, 16 codegen units, v0 mangling, `-C save-temps`, rust-src remapped to `/rustc/<commit>`
  (`build.sh`).
- `census.py` is the alloy-serde packet census plus one relocation kind: R_X86_64_TPOFF32 (23), accepted only when the
  symbol is foldhash `PER_HASHER_NONDETERMINISM` and the #115 field is a negative thread-pointer offset.
- `control.sh` builds the same `main.rs` split back into a library crate and a binary crate (the cut is at
  `#[global_allocator]`). `control.py` counts bytes outside relocation fields that differ from #115.

Observations
------------

- 2 windows, 3083 bytes, 2801 raw-equal, equal outside their relocation fields; a second clean build gives the same
  bodies (`--verify --rebuild`). Both are `<&mut serde_json::Deserializer<StrRead> as Deserializer>::deserialize_map`
  with the `MapVisitor` of `HashMap<_, _, FbBuildHasher<_>>`:
  - 0x1e24360, 1754 bytes, 1602 raw-equal, 40 relocation fields: `HashMap<Address, AccountOverride>` (the
    `StateOverride` map itself).
  - 0x1e24a40, 1329 bytes, 1199 raw-equal, 34 relocation fields: `HashMap<B256, B256>` (the `state` / `stateDiff`
    map of an account override).
  - Each has two TLS offset fields (foldhash seed); the #115 fields of 0x1e24a40 read `fs:0xfffffffffffffa88`
    (`objdump | grep -c`, 2).
- Control: the library/binary split gives functions of the same two lengths that differ in 239 (1754) and 220 (1329)
  bytes outside the same fields, from +0x130 and +0x11f.
- In the one-crate build the readers call `fallible_with_capacity` with no `mov ecx, 0x1` before the call, and a
  0x17d (381) byte global copy of it exists; in the split build each reader loads `mov ecx, 0x1` first (the `nm` and
  `objdump` steps in offline.log; split-build lines repeat because two object globs match there).

Inference and limits
--------------------

- In #115 these readers sit in the crate that is linked as the binary (or in a unit with the same property), where
  ThinLTO can internalize `fallible_with_capacity` and fold its constant Fallibility argument. The crate name is not
  shown by these bytes.
- This packet does not test the other readers of the alloy-serde packet list (0x1e24f80, 0x1e25ce0, 0x1e26230)
  in the one-crate layout.
- Both windows are published-crate code (tag `vendored-crates`, research allocation `foundation`): no first-party
  credit. Relocation fields are masked; the census checks the class of each referent but callee identity is not
  proven. No gate changes.

Reproduce
---------

```sh
bash research/work-items/RE-001-node115-rust-core-p02-state-override/run.sh
python3 tools/run_tests.py --only tests/test_node115_rust_core_p02_state_override.py
```
