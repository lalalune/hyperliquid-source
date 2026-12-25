# revm 41.0.0 account loaders, BLOCKHASH and the precompile provider over the node's database shapes

- Component: foundation; dependencies: rust-core, vendored-crates. Issues: #11389 #3918.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `ab4d276324`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 8 complete functions of the node (5,916 bytes, 5,450 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x29951e0` | 354 | two_units | `revm-interpreter 41.0.0 instructions::host::blockhash, entry 0x40 of the opcode table 0x6441f00` |
| `0x299f4d0` | 422 | two_units | `revm-context-interface 41.0.0 JournalTr::load_account_with_code_mut` |
| `0x4e2b310` | 2,200 | six_units | `revm-handler 41.0.0 <EthPrecompiles as PrecompileProvider<CTX>>::run` |
| `0x4f02780` | 639 | two_units | `revm-interpreter 41.0.0 instructions::host::load_account` |
| `0x4f04fc0` | 354 | two_units | `revm-interpreter 41.0.0 instructions::host::blockhash, entry 0x40 of the opcode table 0x649eea0` |
| `0x54793e0` | 596 | four_units | `revm-context-interface 41.0.0 JournaledAccount::load_code_preserve_error` |
| `0x5479640` | 422 | two_units | `revm-context-interface 41.0.0 JournalTr::load_account_with_code_mut` |
| `0x5be8480` | 929 | two_units | `core::cell::once::OnceCell<T>::try_init around the keccak code hash of revm-interpreter 41.0.0` |

Builds: `two_units` is `harness/Cargo.toml`, units as in its profile; `four_units` is `harness/Cargo.toml`, units as in its profile; `six_units` is `harness/Cargo.toml`, units as in its profile.

## What the node code shows

- BLOCKHASH (0x29951e0, 0x4f04fc0) loads one pointer from the context at +0x398, passes it with the block number to 0x43c8b20 (`EvmDb::block_hash_ref`, identified by RE-011-node115-evm-block-hash-43c8b20)
  and uses the result without a test for an error. So the database of these hosts is a one-pointer wrapper around a shared reference, and its error type has no values. The third BLOCKHASH
  handler of the lower tables (0x2995350, still open) also calls a hash table growth function, as `CacheDB` does for its cache of block hashes.
- `load_account` (0x4f02780) and `load_account_with_code_mut` (0x299f4d0, 0x5479640) call the account loader 0x4323870 through a relocated slot in another crate, and 0x43c8ec0
  (`EvmDb::code_by_hash_ref`) for missing code.
- Account maps are hashed with foldhash and a per-map seed: alloy-primitives 1.6 or later with the feature `rand` (1.6.1 here). With 1.5.2 none of these functions is equal.

## The harness

`hosts` defines `StateDb`, a stand-in for the node's state database with four lookups that cannot fail and are never inlined, and three host types: two that read the state directly through
`WrapDatabaseRef<&StateDb>` and one through `&mut CacheDB<&StateDb>`. The crates `base`, `cb`, `cd` and `ca` instantiate the EVM for them in the order in which the node's crates depend on each other, so that
the `#[inline(never)]` loaders are shared as in the node (see RE-002-i11389-revm-shared-call-helper).

Build devices, which say nothing about the node's own calls: the cargo features (which crate holds an opcode table and which runs transactions, plain, inspected, several at once or with a commit) and
the unit counts were found by a search. The contents of `StateDb` are not the node's. ruint is 1.21.1; the node's panic locations fit 1.20.0.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 29 referenced symbols: 15 equal body; 6 different body; 3 not compiled by this harness; 3 static or table; 2 import. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `revm_context::journal::inner::JournalInner<ENTRY>::load_account_mut_optional` | `0x4323870` | nothing | different body: 1596 bytes built, 1696 in the node |
| `revm_handler::precompile_provider::precompile_output_to_interpreter_result` | `0x5be6a80` | revm-handler (20.0.3) _ZN12revm_handler19precompile_provider39precompile_output_ (RE-002-node115-thinlto-external-slots-link) | different body: 743 bytes built, 732 in the node |
| `alloc::sync::Arc<T,A>::drop_slow` | `0x5bde820` | alloc::sync::Arc<T,A>::drop_slow for REVM Bytecode candidate (RE-002-node115-tokio-revm-bytecode-arc) | different body: 261 bytes built, 273 in the node |
| `<opcode_hosts::StateDb as revm_database_interface::DatabaseRef>::block_hash_ref` | `0x43c8b20` | HyperEVM EvmDb::block_hash_ref L1Map<U256,B256> lookup, miss hashes the decimal  (RE-011-node115-evm-block-hash-43c8b20) | different body: 165 bytes built, 920 in the node |
| `<opcode_hosts::StateDb as revm_database_interface::DatabaseRef>::code_by_hash_ref` | `0x43c8ec0` | HyperEVM EvmDb::code_by_hash_ref contract lookup with EMPTY_BYTECODE fallback (RE-011-node115-evm-identity-batch-8) | different body: 255 bytes built, 177 in the node |
| `hashbrown::rustc_entry::<impl hashbrown::map::HashMap<K,V,S,A>>::rustc_entry` | `0x4ef7e50` | hashbrown (0.12.3,0.15.5) _ZN9hashbrown11rustc_entry62_$LT$impl$u20$hashbrown..m (RE-002-node115-hashbrown-revm-context-link) | different body: 391 bytes built, 349 in the node |

Panic locations in crates that the node builds from its own `z_vendor` copy (`revm-context-interface/src/journaled_state.rs`, `revm-context-interface/src/local.rs`) have the file, line and column of the published version used here.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- That a library function is equal does not show which first-party code calls it.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-002-i11389-revm-journal-loaders/harness/Cargo.toml
python3 -B research/work-items/RE-002-i11389-revm-journal-loaders/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
