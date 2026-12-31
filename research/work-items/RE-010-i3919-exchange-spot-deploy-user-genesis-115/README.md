# RE-010-i3919-exchange-spot-deploy-user-genesis-115: `Exchange<A>::spot_deploy_user_genesis` 3-twin family (`0x2c55a20`, `0x55c8fe0`, `0x55c9dd0`)

- Component ID: `exchange` (issue `#3919`)
- Target release and full SHA-256: Linux x86-64 `artifacts/node/115/hl-node`, `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit / reference commit: `2c8b830a38326a5041ee81a401121a0a9045efdf` (`origin/main`)
- Claim status: **observation** for all three complete `.eh_frame` FDEs (`3 × 3,558 B = 10,674 B`), all `38 × 3 = 114` relocation bindings (including `.rodata` string literals, `Once` `Location`/`FnOnce` vtable, writable `.data` `GUARD` slots, GOT `.rela.dyn` targets, and PLT32 callees), all 6 inbound callers, and `tools/unwind_compare_115.py` CFA/LSDA verification (`equal` on all three twins); **stand-in interface** for the six `SpotClearinghouse` domain callees (three of which — `0x3bfa400`, `0x3bf9360`, and `0x3bfbef0` — are already independently matched and registered on `origin/main`, while `0x3bf9590`, `0x3bfb650`, and `0x3bfc380` remain undecided/unmatched in [`RE-010-node115-exchange-binary-inventory`](../RE-010-node115-exchange-binary-inventory/README.md)).
- Scope included and excluded:
  - **Included:** The three monomorphized copies of `Exchange<A>::spot_deploy_user_genesis` (`0x2c55a20..0x2c56806` `SimAux`, `0x55c8fe0..0x55c9dc6` `SimAux`, `0x55c9dd0..0x55cabb6` `LiveAux`), all 38 relocation sites per twin (`5 PLT32`, `19 GOTPCREL`, `14 PC32`), all 6 inbound call sites, and `.eh_frame`/LSDA verification.
  - **Excluded:** No other `Exchange` methods, no progress gate flip (`exchange.gates.identity` stays `false`), no linked executable image, and no execution of `hl-node` or compiled objects.

## Reproduce

Static offline inspection only; `artifacts/node/115/hl-node` is read-only and never executed.

Requirements: `rustc 1.95.0` with `x86_64-unknown-linux-gnu` target (`rustup target add x86_64-unknown-linux-gnu --toolchain 1.95.0`), Python 3.10+ stdlib only, and repo-vendored `equivalent-1.0.3`, `hashbrown-0.15.2`, `indexmap-2.7.1` under `src/node115-risk-spot-hold-reserve/vendor/`.

```sh
packet=research/work-items/RE-010-i3919-exchange-spot-deploy-user-genesis-115
(cd "$packet" && shasum -a 256 -c MANIFEST.sha256)
python3 -B "$packet/verify.py" --controls
python3 -B "$packet/verify.py" --rebuild --controls
python3 tools/run_tests.py --only tests/test_exchange_spot_deploy_user_genesis_115.py
```

The standalone offline compiler invocation executed by [`verify.py`](verify.py) is:

```sh
cargo +1.95.0 rustc --release --offline --locked --target x86_64-unknown-linux-gnu \
  --manifest-path research/work-items/RE-010-i3919-exchange-spot-deploy-user-genesis-115/harness/Cargo.toml \
  -p exch -- -C save-temps -C symbol-mangling-version=v0 -C linker=true -C codegen-units=16
```

## Evidence

All addresses are ELF virtual addresses in `artifacts/node/115/hl-node`. Analysis covers the full 3,558-byte extent of all three FDEs without truncation or timeout.

| Twin | ELF VA range | Variant | `aux` offset | Inbound callers (`call rel32`) | Raw equal | Non-reloc equal | Relocs | Unwind (`unwind_compare_115`) |
| --- | --- | --- | ---: | --- | ---: | ---: | ---: | --- |
| `sim_1` | `0x2c55a20..0x2c56806` | `SimAux` | `+0x7c0` | `0x29490f7` (`0x2948700`), `0x2c5cf88` (`0x2c5cce0`) | `3,406 / 3,558` | `3,406 / 3,406` (`0` diffs) | `38 / 38` | `equal` (`e90ecd545eaac563`, FDE `84 B`, LSDA `45 B`, `7` sites) |
| `sim_2` | `0x55c8fe0..0x55c9dc6` | `SimAux` | `+0x7c0` | `0x543a7d0` (`0x5439d70`), `0x55d68c8` (`0x55d6720`) | `3,439 / 3,558` | `3,406 / 3,406` (`0` diffs) | `38 / 38` | `equal` (`e90ecd545eaac563`, FDE `84 B`, LSDA `45 B`, `7` sites) |
| `live` | `0x55c9dd0..0x55cabb6` | `LiveAux` | `+0x1330` | `0x5439ca0` (`0x5439240`), `0x55d6538` (`0x55d6390`) | `3,441 / 3,558` | `3,406 / 3,406` (`0` diffs) | `38 / 38` | `equal` (`e90ecd545eaac563`, FDE `84 B`, LSDA `45 B`, `7` sites) |

Prior repo evidence corroborated by this byte-level match:
- [`RE-010-node115-exchange-binary-inventory`](../RE-010-node115-exchange-binary-inventory/README.md) (`inventory.tsv`, `open.tsv`, `review.tsv`, `calls.tsv`, `data.tsv`) lists all three FDEs (`0x2c55a20`, `0x55c8fe0`, `0x55c9dd0`, `3,558 B` each) as `owned` (`exchange`, rule `R4 probable`) and records all three `.rodata` error strings (`0x60e6fa`/`0x92a314`, `0x60e735`/`0x92a34f`, `0x60e766`/`0x92a380`).
- All 6 inbound callers are already independently matched and registered on `origin/main`:
  - `research/byte-windows/re-010-node115-spot-deploy-handlers.json` registers `0x2948700` (`2,759 B`, calls `0x2c55a20` at `0x29490f7`), `0x5439d70` (`2,864 B`, calls `0x55c8fe0` at `0x543a7d0`), and `0x5439240` (`2,864 B`, calls `0x55c9dd0` at `0x5439ca0`).
  - `research/byte-windows/fp-exchange.json` registers `0x2c5cce0` (`1,039 B`, calls `0x2c55a20` at `0x2c5cf88`).
  - `research/byte-windows/exchange-token-bootstrap.json` registers `0x55d6720` (`899 B`, calls `0x55c8fe0` at `0x55d68c8`) and `0x55d6390` (`899 B`, calls `0x55c9dd0` at `0x55d6538`).
- Three of the six `SpotClearinghouse` callees are already independently matched and registered on `origin/main`:
  - `0x3bfa400` (`1,039 B`, `SpotClearinghouse::check_genesis_update`) in `research/byte-windows/re-007-node115-genesis-checks.json`.
  - `0x3bf9360` (`555 B`, `SpotClearinghouse::write_user_genesis`) in `research/byte-windows/fp-risk.json`.
  - `0x3bfbef0` (`517 B`, `SpotClearinghouse::write_existing_genesis`) in `research/byte-windows/fp-assets.json`.

### Harness construction and explicit disclosure of stand-ins and safe build devices

- **Offline workspace (`harness/`):** Four crates (`jem_abi`, `base_l1map`, `ext`, `exch`), zero `registry+` entries in [`harness/Cargo.lock`](harness/Cargo.lock) (uses only repo-vendored `equivalent-1.0.3`, `hashbrown-0.15.2`, `indexmap-2.7.1`), `#![forbid(unsafe_code)]` on all three first-party crates (`base_l1map`, `ext`, `exch`), FFI-only `jem_abi` global-allocator declarations (never linked or executed), zero `-Z` flags, zero `-C llvm-args`, zero inline assembly, and zero `black_box` calls inside `spot_deploy_user_genesis` or `validate_user_genesis`.
- **Reconstructed domain logic (`harness/exch/src/main.rs`):**
  1. `validate_user_genesis` forces the global `GUARD` `LazyLock` (`Once`), checks `user != User::zero()` and calls `spot_clearinghouse.check_genesis_limits(token, user_and_wei, existing_token_and_wei)?`, returning `L1Error::SpotDeploy("at most 10000 genesis users and 2 anchor tokens are allowed")` on `false`.
  2. Calls `spot_clearinghouse.check_genesis_update(token, user_and_wei, existing_token_and_wei, blacklist_users)?`.
  3. Checks every `(u, _)` in `user_and_wei` against `self.is_vault(*up) || self.sub_account_tracker.is_sub_account(up)`, returning `L1Error::SpotDeploy("vaults and subaccounts are not allowed in genesis")` if any matches.
  4. Validates and parses every `raw_wei` in `user_and_wei` (`len <= 100`, `parse::<u64>()`) into `parsed_users: Vec<(User, u64)>`.
  5. For each `(existing_token, raw_wei)` in `existing_token_and_wei`: validates `existing_token < spot_clearinghouse.meta.tokens.len()` (`L1Error::UnknownToken`), checks `spot_clearinghouse.token_to_max_supply.contains_key(&existing_token)` (`L1Error::SpotDeploy("missing token max_supply")`), validates/parses `wei`, pushes `(existing_token, wei)` to `parsed_existing`, and calls `spot_clearinghouse.compute_existing_distribution(token, existing_token, wei, &self.staking, blacklist_users)?`.
  6. `spot_deploy_user_genesis` then calls `write_user_genesis(token, &parsed_users)`, `write_existing_genesis(token, &parsed_existing)`, optionally `update_genesis_blacklist(token, blacklist_users)`, forces `GUARD` again, and returns `Ok(())`.
- **Twin structural split:** `Exchange<SimAux>` places `aux` at `+0x7c0` (0-sized `SimAux`, so `vaults` is at `+0xa18`, `staking` at `+0xd88`, and `sub_account_tracker` at `+0x3c90`), whereas `Exchange<LiveAux>` inserts `LiveAux([u8; 0xb70])` at `+0x7c0` (shifting `vaults` to `+0x1588`, `staking` to `+0x18f8`, and `sub_account_tracker` to `+0x4800`).
- **Explicit disclosure of stand-ins and safe codegen/linkage devices:**
  - `SpotClearinghouse::{check_genesis_limits, check_genesis_update, compute_existing_distribution, write_user_genesis, write_existing_genesis, update_genesis_blacklist}` in [`harness/ext/src/lib.rs`](harness/ext/src/lib.rs) are `#[inline(never)]` stand-in interfaces matching the observed ABI and return types.
  - `L1Error` in [`harness/ext/src/lib.rs`](harness/ext/src/lib.rs) is a minimal `#[repr(u16)]` stand-in preserving the observed discriminant layout (`ParseInt = 0xbc`, `SpotDeploy(&'static str) = 0xee`, `UnknownToken = 0xfa`, `StringTooLong = 0x158`, plus size/drop-flag padding variants `Pad([u128; 6]) = 0`, `Text(String) = 1`, `Last(String) = 0x1a1`).
  - `SpotClearinghouse.cell: Cell<u8>` models interior mutability on `SpotClearinghouse` (matching the real clearinghouse's `UnsafeCell`/`Cell` fields so LLVM suppresses `noalias` assumptions across `&self` calls).
  - `Unval<String>::validate` creates an empty `let _keep = String::new();` so LLVM does not mark `Unval<String>::validate` as pure/readonly in cross-crate ThinLTO metadata.
  - `validate_user_genesis` uses `let mut checked_user = std::mem::MaybeUninit::<User>::uninit();` (100% safe Rust under `#![forbid(unsafe_code)]`, zero initialization instructions, zero drop glue) together with `let mut iter = user_and_wei.iter(); if !user_and_wei.is_empty() { if iter.any(...) }` so the copied `User` stack slot remains live across Loop 1 rather than being merged by LLVM `StackColoring` with `parsed_existing` (`sub rsp, 0x188`) and so the slice-end computation orders cleanly around the vault/sub-account loop.
  - `sub_ops::{sub_ins, sub_alt1, sub_alt2}` and `ext::{ext_push_u, ext_push_e}` are separate linkage drivers ensuring `IndexMap<User, User>::hash`, `IndexMapCore<User, User>::get_index_of`, and both `RawVec::grow_one` monomorphizations (`(usize, u64)` and `(User, u64)`) compile as separate cross-CGU/cross-crate symbols matching the node call graph.

### Complete relocation binding summary (`38 / 38` per twin; `114 / 114` total)

Every relocation is verified in [`records.json`](records.json) and replayed by [`verify.py`](verify.py):

- **5 `PLT32` (`kind=4`):**
  - `_Unwind_Resume` (`0x63f0a50`): external libunwind PLT thunk.
  - `alloc::collections::vec_deque::VecDeque<(User, Vault)>::binary_search_by` (`0x24cd450`): compiled callee matches node outside its 5 relocations (477 B).
  - `alloc::collections::vec_deque::VecDeque<(User, Vault)>::binary_search_by` (`0x57f8ff0`): compiled callee matches node outside its 5 relocations (477 B).
  - `alloc::collections::vec_deque::VecDeque<(usize, u64)>::binary_search_by` (`0x24c5280`): compiled callee matches node outside its 0 relocations (289 B).
  - `alloc::collections::vec_deque::VecDeque<(usize, u64)>::binary_search_by` (`0x57f47c0`): compiled callee matches node outside its 0 relocations (289 B).
  - `indexmap::map::IndexMap<User, User>::hash` (`0x4717440`): same library function (20-byte key SipHash), different length (node 363 B inlines User::hash, registered in RE-002-node115-indexmap-hash-calls-link; build 355 B calls User::hash).
  - `indexmap::map::core::IndexMapCore<User, User>::get_index_of` (`0x3ed25b0`): compiled callee matches node outside its 8 relocations (290 B).
- **19 `GOTPCREL` (`kind=9`, every slot verified in `.rela.dyn`):**
  - 6 `SpotClearinghouse` stand-in callees (`0x64e7d20 -> 0x3bf9590`, `0x64e7d28 -> 0x3bfa400` [matched], `0x64e7d30 -> 0x3bfb650`, `0x64e7d38 -> 0x3bf9360` [matched], `0x64e7d40 -> 0x3bfbef0` [matched], `0x64e7d48 -> 0x3bfc380`).
  - `memcmp` (`0x64dfb50` `R_X86_64_GLOB_DAT -> memcmp`).
  - `RawVec<(usize, u64)>::grow_one` (`0x64e64d8` `R_X86_64_RELATIVE -> 0x43bbbf0`, registered in `RE-002-node115-vecdeque-growth-link`) and `RawVec<(User, u64)>::grow_one` (`0x64e6690` `R_X86_64_RELATIVE -> 0x43bbe20`, registered in `RE-002-node115-wave20-clone-growth-link`); verified to be two distinct compiled monomorphizations in the build object.
  - `_rjem_sdallocx` (8×, `0x64df4a0` `R_X86_64_RELATIVE -> 0x635de30`, registered in `RE-002-node115-jemalloc-source-link`).
  - `std::sys::sync::once::futex::Once::call` (2×, `0x64df9f0` `R_X86_64_RELATIVE -> 0x5c87d50`, registered in `RE-002-node115-std-table-link`).
- **14 `PC32` (`kind=2`, verified byte-for-byte in both build objects and node `#115`):**
  - 4 `.rodata` string literal references: `"at most 10000 genesis users and 2 anchor tokens are allowed"` (59 B at `0x60e6fa`/`0x92a314`), `"vaults and subaccounts are not allowed in genesis"` (2×, 49 B at `0x60e735`/`0x92a34f`), and `"missing token max_supply"` (24 B at `0x60e766`/`0x92a380`).
  - 2 `core::panic::Location` references at `0x63fe278` (`.data.rel.ro`, `/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/std/src/sync/once.rs:219:20`).
  - 2 `FnOnce` vtable references at `0x63fe250` (40 B in `.data.rel.ro`, `size=8`, `align=8`, two `R_X86_64_RELATIVE` `.text` pointers).
  - 6 writable `.data` `GUARD` `LazyLock` references (`2×` base `0x64f01c0` with `R_X86_64_RELATIVE` init fn ptr, `4×` `Once` state `0x64f01d8` at `+0x18` with initial state `3` `INCOMPLETE`).

### Two-build determinism & negative controls (recorded in [`offline.log`](offline.log))

- Two independent clean offline builds produced byte-identical `bodies.bin` (`7,116 B`, SHA-256 `1045713b4cba7d6467bce808c7b7d1d5978c06f26de0a38dc962e310b2c12a3b`) and `records.json` (SHA-256 `fd2a479679daa5a18739a3bebf9da0db27c64d9d8fb7efdb10da565ce6d6aa69`).
- Exhaustive single-byte corruption across all `3,406 × 3 = 10,218` non-relocation bytes rejected.
- Truncated/extended extents, deleted/empty relocations, cross-twin `SimAux`/`LiveAux` swap, `.rodata` string byte mutation, `Once` `Location` line mutation, `FnOnce` vtable VA mutation, `GUARD` `.data` VA mutation, `R_X86_64_RELATIVE` and `R_X86_64_GLOB_DAT` GOT mutations, caller mutation, object-level `.eh_frame`/LSDA flips, `unwind_registry` verdict/digest/size/VA mismatches, LFS pointer stub, wrong node SHA-256, and two compiled source-level mutations (wrong_live_aux_offset(0xb78):rejected(diffs=11); wrong_string_too_long_tag(0x159):rejected(diffs=2)) all rejected.

## Results and limitations

- **Matched `.text` coverage:** `10,674 / 10,674 B` across 3 complete FDEs (`3 × 3,558 B`), `10,218 / 10,218` non-relocation bytes equal (`0` diffs), `114 / 114` relocation fields (`38 × 3`) bound and verified, and `6 / 6` inbound callers verified.
- **Unwind verification (`tools/unwind_compare_115.py` & `tools/unwind_registry.py`):**
  - All three twins (`0x2c55a20`, `0x55c8fe0`, `0x55c9dd0`) achieve **`equal`** (`e90ecd545eaac563`, FDE `84 B`, LSDA `45 B`, `7` call sites, `rc == 0` from `tools/unwind_compare_115.py`).
- **Limitations:** The six `SpotClearinghouse` domain callees use stand-in interfaces inside this harness (three of which — `0x3bfa400`, `0x3bf9360`, `0x3bfbef0` — are already independently matched in other shards, while `0x3bf9590`, `0x3bfb650`, `0x3bfc380` remain unmatched), `IndexMap::hash` (`355 B` build vs `363 B` node) leaves `User::hash` out of line in this harness, `validate_user_genesis` uses safe `MaybeUninit<User>` / `iter.any` lifetime shaping to match LLVM's stack-slot layout, and `bodies.bin` holds unplaced relocatable object code rather than a linked image. No progress gate is requested (`exchange.gates.identity` stays `false`).
- **Next concrete question:** Reconstruct the three remaining unmatched `SpotClearinghouse` genesis helpers (`0x3bf9590`, `0x3bfb650`, `0x3bfc380`) and the remaining unmatched `Exchange<A>` action handlers in `RE-010-node115-exchange-binary-inventory/open.tsv`.
