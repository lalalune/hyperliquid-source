# RE-011: node #115 Clone of an EVM database and an L1Map (`0x518d140`)

Issue #3918, component `evm`. Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Addresses are ELF virtual addresses. Static analysis only; nothing was executed.

**Question:** does independently written Rust compile to the complete function
`0x518d140..0x518d271` (one `.eh_frame` FDE, 305 bytes)?

**Result:** yes. A derived `Clone` of a struct holding an EVM database (0x1b20 bytes) and an
L1Map compiles to a post-ThinLTO function of the same length. All 305 bytes are equal outside
9 relocation fields; 272 bytes are raw-equal. One window is newly registered (evm, first-party).

## Observations (offline.log)

- The function clones field 0 by calling GOT slot `0x64e95a0`, which holds `0x3915d30`.
  owners.tsv proves `0x3915d30` evm by its own panic Location `l1/src/evm/evm_db.rs:91`.
- Field 1, at `+0x1b20`, is an enum. The value `i64::MIN` in its first word selects a
  `BTreeMap` (root `+0x1b28`, height `+0x1b30`, length `+0x1b38`); any other value is a ring
  (`VecDeque`) whose capacity is the niche. The B-tree clone is inlined: an empty map gives an
  empty map, else `root.unwrap()` (Location `0x64a3eb8`, alloc `btree/map.rs:306:46`) and
  `clone_subtree` `0x5228f80`. The ring clone is the out-of-line call `0x5832030`.
- On unwind out of the map clone, the cloned database is dropped by `0x51c3190`.
- `run.py --dests` decodes every relocation field of the rebuilt object to a #115 destination:
  EvmDb clone `0x3915d30`, B-tree subtree clone `0x5228f80`, ring clone `0x5832030`,
  drop `0x51c3190`, memcpy, `unwrap_failed`, `panic_in_cleanup` and `_Unwind_Resume`.

## Inferences and limits

- `0x3915d30` (registered under storage as "Save, select and reopen an exact EVM height") is
  called here as the `Clone` of the database type: it writes a 0x1b20-byte value from `&self`.
  That fits a hand-written `impl Clone for EvmDb` that reopens the database. Not checked further.
- `db::EvmDb` and the L1Map row type are layout stand-ins. Their bodies are not claimed; only
  the pair `Clone` is credited. The name `DbAndMap` is descriptive, not recovered.
- The owner is taken as evm because the struct holds the evm database type. owners.tsv leads the
  function to sysroot:alloc only because the inlined B-tree clone carries an alloc Location.
- The 78 other harness functions that match #115 are already registered and are not credited.
- No gate changes. The caller (`0x55ed094` inside `0x55ea030`) is not compared.

## Reproduce

rustc 1.95.0, release profile, thin LTO, overflow checks, codegen-units 16, prefixed jemalloc.
All dependencies are vendored in this repository (`--offline --locked`).

```sh
p=research/work-items/RE-011-node115-evm-db-pair-clone
(cd $p && sha256sum -c MANIFEST.sha256)
python3 $p/run.py --verify
python3 $p/run.py --build "$TMPDIR/b" && python3 $p/run.py --verify --rebuild "$TMPDIR/b/release/deps"
```
