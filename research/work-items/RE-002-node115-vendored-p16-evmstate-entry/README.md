# RE-002 vendored-crates p16: revm `EvmState` `rustc_entry` (two copies), `EvmStorage` `rustc_entry` and both `reserve_rehash`

Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Nothing from the node is executed.

Status: **six windows, relocation-qualified match** (every byte outside the recorded relocation fields is equal). Upstream
code: the std/hashbrown `HashMap::rustc_entry` instance for `HashMap<Address, revm_state::Account, FbBuildHasher<20>>`
(revm `EvmState`), called from revm-context 41.0.0 `JournalInner::load_account_mut_optional` (`self.state.entry(address)`).
Tagged `dependency: vendored-crates`, component `foundation`. Not first-party credit.

| #115 FDE | bytes | raw equal | equal outside relocation fields | only direct caller |
| --- | --- | --- | --- | --- |
| `0x3ed7040..0x3ed71a8` | 360 | 352 | 352/352 (2 fields) | `0x4323870` (load_account_mut_optional, 1,696 B) |
| `0x4ef78b0..0x4ef7a18` | 360 | 352 | 352/352 (2 fields) | `0x5463980` (load_account_mut_optional, 1,546 B) |
| `0x3ee52a0..0x3ee596c` | 1,740 | 1,688 | 1,688/1,688 (13 fields) | none; reached through GOT slot `0x64e6d48` named by both rows above |
| `0x3ed6d80..0x3ed6edc` | 348 | 340 | 340/340 (2 fields) | `0x433bcf0` (revm storage load path, 2,265 B) |
| `0x3ee1680..0x3ee1cb6` | 1,590 | 1,550 | 1,550/1,550 (10 fields) | none; reached through GOT slot `0x64e7028` named by the row above |
| `0x3eda870..0x3edae06` | 1,430 | 1,391 | 1,390/1,390 (10 fields) | none; reached through GOT slot `0x64e7030` (rustc_entry copies `0x2a318d0` / `0x3ed6ee0`, registered elsewhere) |

Rows 4 and 5 are the same pair for revm `EvmStorage` (`HashMap<U256, EvmStorageSlot, FbBuildHasher<32>>`, 0x68-byte
buckets): `rustc_entry` from revm-context-interface 41.0.0 `JournalLoadedAccount::sload_concrete_error`
(`self.account.storage.entry(key)`), instantiated by `JournalInner::sload` in the harness, and its grow path. The
part lists called `0x3ed6d80` a derived `partial_cmp`; its bytes are this `rustc_entry`.

Row 6 is `RawTable<(Address, HashSet<U256>)>::reserve_rehash` (FbBuildHasher<20>, 64-byte buckets): the grow path of
revm-handler 41.0.0 `pre_execution::load_accounts` (`AddressMap<HashSet<StorageKey>>`, `map.entry(address).or_default()`).
Its rustc_entry copies `0x2a318d0` (only caller `0x2668560`, registered as `load_accounts`) and `0x3ed6ee0` are registered by
other packets; both name GOT slot `0x64e7030`, which holds `0x3eda870`. In the harness this instance lives in the bin crate
(`main.rs`: `m_la::la` copies the load_accounts loop, `wcb` keeps `fallible_with_capacity` outlined, `resvb::tr` adds a
`try_reserve` caller so the `Fallibility` argument stays a runtime value as in #115). Build devices, not claims about #115
source layout. Negative results: the same user in the lib crate puts a third reserve_rehash in the lib unit and rustc outlines
`rehash_in_place` in all three (857/869/890 B, prior matches lost); without the `try_reserve` caller the body is 1,406 B
(Fallibility constant-folded); without `wcb` it is 1,660 B (fallible_with_capacity inlined). Adding `main.rs` code changed
the harness link layout, so all six stored bodies were rebuilt (relocation-field contents only; outside-field bytes unchanged).

The third row is `RawTable<(Address, revm_state::Account)>::reserve_rehash` with the FbBuildHasher<20> hasher closure,
the grow path that `rustc_entry` calls. Its relocation fields resolve in #115 to `fallible_with_capacity` (`0x3ed8040`,
direct call), the foldhash global seed, memcpy / memmove imports, `_rjem_sdallocx`, `panic_fmt`, the 16-byte EMPTY
control-byte constant at `0x454f80` (`0x80` x16) and the "Hash table capacity overflow" message at `0x49bd80`
(data read with pyelftools; the data bytes are not part of the window).

The registry rows (`research/byte-windows/vendored-crates-p16-evmstate-entry.json`) use the linked harness body:
relocation fields hold the displacements of the harness link, not values copied from #115.

## How to reproduce

`python3 research/work-items/RE-002-node115-vendored-p16-evmstate-entry/verify.py` builds `harness/` twice from clean
(`cargo +1.95.0 build --release --offline --locked`, `CARGO_INCREMENTAL=0`,
`RUSTFLAGS="-Csymbol-mangling-version=v0 -Clink-arg=-Wl,--emit-relocs"`), requires identical builds, runs seven tamper
controls, compares the v0-named instance with both #115 bodies and resolves each relocation field in #115.
`offline.log` is the full output; `tests/test_vendored_p16_evmstate_entry_115.py` rechecks the committed bodies.
The harness needs alloy-primitives 1.7.3, revm-context / revm-state / revm-database-interface 41.0.0 and
alloy-eip7928 0.4.1 from the local cargo registry (Cargo.lock committed).

## Observations (from #115 bytes, in offline.log)

- Both bodies are byte-identical. In both, field +20 reads GOT slot `0x64dfa78` (-> `0x64ffe90`, the foldhash global
  seed) and field +348 calls `reserve_rehash` through GOT slot `0x64e6d48` (-> `0x3ee52a0`). The harness symbols are
  `foldhash::seed::global::GLOBAL_SEED_STORAGE` and `RawTable<(Address, Account)>::reserve_rehash`.
- The hash is foldhash (per-map seed at map +0x20 and the global seed). Buckets are 0xa8 bytes with the 20-byte key
  first, which fits `(Address, revm_state::Account)`.
- Each copy has exactly one direct caller, a `load_account_mut_optional` instance (two revm copies in the node; the
  neighbouring windows are revm-context 41.0.0 `JournalInner` functions).

## Inferences (what the build needed; reproduced, not proven unique)

- Both `reserve_rehash` bodies match only when `RawTableInner::fallible_with_capacity` stays outlined (#115 calls it
  directly from exactly three functions: `0x3eda870`, `0x3ee1680`, `0x3ee52a0`) and `rehash_in_place` is inlined.
  The harness gets that with the `wc` module (`with_capacity_and_hasher` users of `EvmState` and `EvmStorage`) and
  one `JournalInner::sload` user (`m_sload`). Scratch builds during the search (not reproduced by verify.py): without
  `wc` the `EvmState` body is 1,981 B (`fallible_with_capacity` inlined); adding plain `EvmStorage::insert` users or a
  `JournalInner::tstore` user outlines `rehash_in_place` (857 B / 890 B bodies). An earlier revision of this packet used
  four std-RandomState "company" maps instead of `m_sload`; they are not needed and were removed.
- The third #115 caller of `fallible_with_capacity`, `0x3eda870` (1,430 B), is `reserve_rehash` for 0x40-byte buckets
  with a 20-byte foldhash key and a 40-byte value; it fits revm-state `TransientStorage`
  (`AddressMap<StorageKeyMap<StorageValue>>`, used by `tstore`; reached through GOT slot `0x64e7030` from the `rustc_entry`
  windows `0x2a318d0` / `0x3ed6ee0` and from `0x4e2abe0`). Not matched here: a `tstore` user in this harness outlines `rehash_in_place`.

- The part list called these same-destination duplicates of 0x2a318d0. They are not: that window has 0x40 buckets.
- `rustc_entry` stays outlined and calls `reserve_rehash` through the GOT only when the caller lives in a library crate,
  a second `EvmState` entry user sits in another module of that crate (`other::st2`), and a `try_reserve` user exists
  (`resv::tr`) so `reserve_rehash` takes fallibility as an argument (`mov ecx, 1`). Without `try_reserve` the body is
  354 B; in a bin crate the call is direct (359 B); with a single caller in a lib crate `rustc_entry` is inlined. These three negative results come from scratch builds during the search and are not
  reproduced by verify.py.
- `NodeDb` is a stand-in database (the node database is first-party); it does not affect the `rustc_entry` body.

## Unknowns

- The two callers `0x4323870` / `0x5463980` are not compared here (they depend on the node database type).
- Unwind records are covered by the bulk unwind run, not by this packet.
