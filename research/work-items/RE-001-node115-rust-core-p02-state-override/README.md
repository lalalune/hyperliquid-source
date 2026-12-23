RE-001: node 115 state-override HashMap<B256, B256> reader (rust-core part 02, #11390)
=====================================================================================

Target: Linux x86-64 hl-node 115, sha256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static only: the captured binary is read, never executed. Every number below is in [offline.log](offline.log)
(produced by [run.sh](run.sh)) or [census.json](census.json).

Question
--------

RE-001-node115-rust-core-p02-alloy-serde (alloy-serde 2.1.1) left the two foldhash HashMap readers of the eth_call
state override (0x1e24360, 1754 bytes; 0x1e24a40, 1329 bytes) without a same-length match. Does a layout in which
the jsonrpsee parameter decoding sits in the binary crate reproduce them?

Method
------

- `crate/src/main.rs` holds the `#[rpc]` trait of the evm-rpc server macro sources reduced to the two methods that take
  a `StateOverride` (`eth_call`, `eth_estimateGas`), the server impl and `main`, all in one binary crate.
- `crate/Cargo.lock` equals the alloy-serde packet lockfile (`cmp`, exit 0). `crate/Cargo.toml` adds only
  `[profile.release.package.foldhash] codegen-units = 1` (`diff` in offline.log). Release profile: opt-level 3,
  overflow checks, ThinLTO, 16 codegen units, v0 mangling, `-C save-temps`, rust-src remapped to `/rustc/<commit>`
  (`build.sh`).
- `census.py` is the alloy-serde packet census plus one relocation kind: R_X86_64_TPOFF32 (23), accepted only when the
  symbol is foldhash `PER_HASHER_NONDETERMINISM` and the #115 field is a negative thread-pointer offset.
- `control.sh` builds the same sources split into a library crate (trait, server, module) and a binary crate
  (allocator, `main`). `control.py` counts bytes outside relocation fields that differ from #115.

Observations
------------

- 1 window, 1329 bytes, 1199 raw-equal, equal outside its 34 relocation fields; a second clean build gives the same
  body (`--verify --rebuild`).
  - 0x1e24a40: `<&mut serde_json::Deserializer<StrRead> as Deserializer>::deserialize_map::<<HashMap<B256, B256,
    FbBuildHasher<32>> as Deserialize>::deserialize::MapVisitor>` (the `state` / `stateDiff` map of an account
    override). Operand classes in census.json: 15 function starts, 9 GOT slots of functions, 1 other GOT slot,
    2 PLT or data, 5 relocated data, 2 TLS offsets. Both #115 TLS fields read `fs:0xfffffffffffffa88`.
- Control: the library/binary split gives a 1329-byte function that differs in 220 bytes outside the same 34 fields,
  starting at +0x11f.
- `RawTableInner::fallible_with_capacity` is 0x17d (381) bytes in the one-crate build and the reader calls it with no
  `mov ecx, 1`; in the split build it is 0x1c9 (457) bytes and every caller loads `mov ecx, 0x1` first (the `nm` and
  `objdump` steps in offline.log; the split-build lines repeat because both object globs match there).
- 0x1e24360 (HashMap<Address, AccountOverride>) is not reproduced: this build has no 1754-byte function there.

Inference and limits
--------------------

- In the split build the reader passes a Fallibility argument (`mov ecx, 1`) to an exported
  `RawTableInner::fallible_with_capacity`; in the one-crate build that function is internal to the binary crate and
  its constant arguments are folded, as at the #115 callee. So #115 decodes these parameters in the crate that
  links the binary, or in a unit with the same property; the crate name is not shown by these bytes.
- The window is published-crate code (tag `vendored-crates`, research allocation `foundation`): no first-party credit.
  Relocation fields are masked; the census checks the class of each referent but callee identity is not proven.
  No gate changes.

Reproduce
---------

```sh
bash research/work-items/RE-001-node115-rust-core-p02-state-override/run.sh
python3 tools/run_tests.py --only tests/test_node115_rust_core_p02_state_override.py
```
