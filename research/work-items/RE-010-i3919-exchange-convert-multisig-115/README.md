# RE-010-i3919-exchange-convert-multisig-115: `Exchange<A>::convert_to_multi_sig_user` 3-twin family (`0x2c77bb0`, `0x5610500`, `0x5610f90`)

- Component ID: `exchange` (issue `#3919`, also references `#11358`)
- Target release and full SHA-256: Linux x86-64 `artifacts/node/115/hl-node`, `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit / reference commit: `34fbc31e583c1585f92ce485c3119d9b6b0329d9` (`origin/main`)
- Claim status: **observation** for all three complete `.eh_frame` FDEs (`3 × 2,691 B = 8,073 B`), all `24 × 3 = 72` relocation bindings, all 6 inbound callers, and `tools/unwind_compare_115.py` CFA/LSDA verification; **stand-in interface** for the two domain callees (`MultiSigTracker::remove_user` at `0x3bf12b0`, separately matched in [`RE-001-node115-p06-address-map-remove`](../RE-001-node115-p06-address-map-remove/README.md), and `MultiSigTracker::register_user` at `0x3bf1740`, separately matched in [`RE-001-node115-p06-multisig-set`](../RE-001-node115-p06-multisig-set/README.md)).
- Scope included and excluded:
  - **Included:** The three monomorphized copies of `Exchange<A>::convert_to_multi_sig_user` (`0x2c77bb0..0x2c78633` `SimAux`, `0x5610500..0x5610f83` `LiveAux`, `0x5610f90..0x5611a13` `SimAux`), all 24 relocation sites per twin (`16 PLT32`, `6 GOTPCREL`, `2 PC32`), all 6 inbound call sites, and `.eh_frame`/LSDA verification.
  - **Excluded:** No other `Exchange` methods, no progress gate flip (`exchange.gates.identity` stays `false`), no linked executable image, and no execution of `hl-node` or compiled objects.

## Reproduce

Static offline inspection only; `artifacts/node/115/hl-node` is read-only and never executed.

Requirements: `rustc 1.95.0` with `x86_64-unknown-linux-gnu` target (`rustup target add x86_64-unknown-linux-gnu --toolchain 1.95.0`), Python 3.10+ stdlib only, and repo-vendored `equivalent-1.0.3`, `hashbrown-0.15.2`, `indexmap-2.7.1` under `src/node115-risk-spot-hold-reserve/vendor/`.

```sh
packet=research/work-items/RE-010-i3919-exchange-convert-multisig-115
(cd "$packet" && shasum -a 256 -c MANIFEST.sha256)
python3 -B "$packet/verify.py" --controls
python3 -B "$packet/verify.py" --rebuild --controls
python3 tools/run_tests.py --only tests/test_exchange_convert_multisig_115.py
```

The standalone offline compiler invocation executed by [`verify.py`](verify.py) is:

```sh
cargo +1.95.0 rustc --release --offline --locked --target x86_64-unknown-linux-gnu \
  --manifest-path research/work-items/RE-010-i3919-exchange-convert-multisig-115/harness/Cargo.toml \
  -p exch -- -C save-temps -C symbol-mangling-version=v0 -C linker=true -C codegen-units=8
```

## Evidence

All addresses are ELF virtual addresses in `artifacts/node/115/hl-node`. Analysis covers the full 2,691-byte extent of all three FDEs without truncation or timeout.

| Twin | ELF VA range | Variant | `perp_dexs` offset | Inbound callers (`call rel32`) | Raw equal | Non-reloc equal | Relocs | Unwind (`unwind_compare_115`) |
| --- | --- | --- | ---: | --- | ---: | ---: | ---: | --- |
| `sim_1` | `0x2c77bb0..0x2c78633` | `SimAux` | `+0x7c0` | `0x239acc1` (`0x239ac10`), `0x2c09353` (`0x2c08f00`) | `2,595 / 2,691` | `2,595 / 2,595` (`0` diffs) | `24 / 24` | `equal` (`7c829e0bfbaf965b`, FDE `84 B`, LSDA `65 B`, `9` sites) |
| `live` | `0x5610500..0x5610f83` | `LiveAux` | `+0x1330` | `0x551eced` (`0x551e560`), `0x58c2b31` (`0x58c2a80`) | `2,605 / 2,691` | `2,595 / 2,595` (`0` diffs) | `24 / 24` | `padding` (`0def49125f9faf7e`, FDE `84 B`, LSDA `65 B`, `9` sites) |
| `sim_2` | `0x5610f90..0x5611a13` | `SimAux` | `+0x7c0` | `0x55357fd` (`0x5535070`), `0x58c2c51` (`0x58c2ba0`) | `2,605 / 2,691` | `2,595 / 2,595` (`0` diffs) | `24 / 24` | `equal` (`7c829e0bfbaf965b`, FDE `84 B`, LSDA `65 B`, `9` sites) |

Prior repo evidence corroborated by this byte-level match:
- [`RE-010-i11358-multi-sig-users`](../RE-010-i11358-multi-sig-users/README.md) and [`RE-010-node115-signer-and-transfer-handlers`](../RE-010-node115-signer-and-transfer-handlers/README.md) document arm 53 (`0x2c08f00` -> `0x2c77bb0`) and the exact validation order and error tags (`0x127`, `0x128`, `0x129`, `0x12a`).
- `research/byte-windows/action-dispatch-p02.json` registers the recording (`0x551e560` -> `0x5610500`) and timed (`0x5535070` -> `0x5610f90`) wrappers for `[53:convert_to_multi_sig_user]`.
- [`RE-001-node115-p06-address-map-remove`](../RE-001-node115-p06-address-map-remove/README.md) (`0x3bf12b0`, `1,165 B`) and [`RE-001-node115-p06-multisig-set`](../RE-001-node115-p06-multisig-set/README.md) (`0x3bf1740`, `1,749 B`) independently match the two `MultiSigTracker` callees invoked via `GOTPCREL` slots `0x64e7930` and `0x64e7f18`.
- [`RE-002-node115-indexmap-hash-calls-link`](../RE-002-node115-indexmap-hash-calls-link/README.md) independently registers `0x4717440` (`IndexMap::hash` for a 20-byte key, `363 B`).
- [`RE-012-i3927-signer-remap`](../RE-012-i3927-signer-remap/README.md) documents the same `rustc 1.95.0` CGU colocation effect on `alloc::collections::btree::navigate::LazyLeafRange::init_front`.

Observed ABI, layout, and behavior:
- Signature: `fn(&mut Exchange<A>, User, Option<MultiSigSigners>) -> Result<(), L1Error>` (`rdi` = 112-byte `Result<(), L1Error>` sret out-pointer, `rsi` = `&mut Exchange<A>`, `rdx` = `user: &User`, `rcx` = `signers: Option<MultiSigSigners>` by pointer; stack frame `sub rsp, 0x108`).
- `Exchange<A>` offsets (`SimAux` size `0`, `LiveAux` size `0xb70`):
  - `spot_users: IndexMap<User, SpotUserState>` at `+0x3f0` (`core` at `+0x408`, unchanged across `SimAux`/`LiveAux`).
  - `aux: A` at `+0x7c0`.
  - `perp_dexs: Vec<PerpDex>` at `+0x7c0` (`SimAux`) / `+0x1330` (`LiveAux`), element stride `0x518` (`user_states` at `PerpDex + 0x60`).
  - `vaults: L1Map<User, Vault>` at `+0xa18` (`SimAux`) / `+0x1588` (`LiveAux`), `Vault` size `0xb8` (entry `(User, Vault)` stride `0xd0`).
  - `sub_account_tracker: SubAccountTracker` at `+0x3c90` (`SimAux`) / `+0x4800` (`LiveAux`), with `sub_account_to_user: IndexMap<User, User>` at `SubAccountTracker + 0x10` (`+0x3ca0` / `+0x4810`).
  - `multi_sig_tracker: MultiSigTracker` at `+0x4018` (`SimAux`) / `+0x4b88` (`LiveAux`).
- Validation flow:
  1. Check `self.user_exists(user)` (`perp_dexs.iter().any(|dex| dex.contains_user(user)) || self.spot_contains_user(user)`); if false, return `Err(L1Error::MultiSigUserNotFound)` (`0x127`).
  2. If `signers` is `None`, call `self.multi_sig_tracker.remove_user(user)` (`0x3bf12b0`).
  3. Otherwise iterate `for &signer in &signers.authorized_users` (`BTreeSet<User>`):
     - If `!self.user_exists(signer)`, return `Err(L1Error::MultiSigSignerNotFound)` (`0x128`).
     - If `self.is_vault_or_sub_account(signer)` (`self.is_vault(signer) || self.sub_account_tracker.is_sub_account(&signer)`), return `Err(L1Error::MultiSigInvalidSigner)` (`0x129`).
     - If `signer == user`, return `Err(L1Error::MultiSigSelfSigner)` (`0x12a`).
  4. Call `self.multi_sig_tracker.register_user(user, signers.authorized_users, signers.threshold)` (`0x3bf1740`).

## Implementation and comparison

Independent offline workspace under [`harness/`](harness/Cargo.toml) (`0` `registry+` lines in [`harness/Cargo.lock`](harness/Cargo.lock); patches `equivalent 1.0.3`, `hashbrown 0.15.2`, `indexmap 2.7.1` from `src/node115-risk-spot-hold-reserve/vendor/`):
- All first-party crates ([`base_l1map`](harness/base_l1map/src/lib.rs), [`ext`](harness/ext/src/lib.rs), [`exch`](harness/exch/src/main.rs)) carry `#![forbid(unsafe_code)]`.
- [`jem_abi`](harness/jem_abi/src/lib.rs) provides the FFI-only `_rjem_*` `GlobalAlloc` shim so the compiled `BTreeMap::IntoIter::dying_next` (`938 B`) and `BTreeMap::drop` (`139 B`) callees emit `_rjem_sdallocx` identically to node `#115` (objects are statically inspected and never linked or executed).
- Key structural/CGU details (honestly disclosed):
  1. **`#[inline]` on `impl Hash for User`:** Enables LLVM ThinLTO to infer `memory(argmem: read)` and `captures(none)` on `IndexMap::hash` so `MemCpyOptimizer` forwards the key pointer directly at all 5 hash call sites.
  2. **By-value `is_vault_or_sub_account(&self, user: User)` + module-scoped `sub_accounts::SubAccountTracker::is_sub_account`:** Preserves the exact upfront stack copy of `signer`, the LICM loop-invariant pointer hoist order (`vaults`, `spot_users.core`, `sub_account_to_user`), and the ThinLTO import cutoff keeping `IndexMapCore::get_index_of` out of line.
  3. **Support modules & `codegen-units=8`:** `perp_ops`, `spot_ops`, `sub_ops`, and `set_ops` provide external consumers so library helpers (`RawTable::find`, `IndexMapCore::get_index_of`, `dying_next`, `BTreeMap::drop`) stay out of line, while `-C codegen-units=8` colocates `BTreeMap::Iter::next` and `LazyLeafRange<Immut, User, SetValZST>::init_front` in the same pre-LTO CGU (yielding the exact 3× `0xe6` tail-duplicated `init_front` CFG) without merging `is_sub_account` or `L1Map::contains_key` into `convert_to_multi_sig_user`'s pre-LTO CGU.

Relocation closure (all `24 / 24` fields per twin verified in [`records.json`](records.json)):
- **16 `PLT32` (`kind=4`):**
  - `IndexMap<User, _>::hash` (5×): `0x4717440` — same 20-byte key SipHash library function (`363 B` in node, already registered in [`RE-002-node115-indexmap-hash-calls-link`](../RE-002-node115-indexmap-hash-calls-link/README.md); `355 B` in build where `User::hash` stays out of line).
  - `RawTable::find` (`PerpUserState`, stride `0x98`, 2×): `0x3ee6740` — **compiled callee matches node outside its 8 relocations (`316 B`, `0` diffs)**.
  - `RawTable::find` (`SpotUserState`, stride `0x70`, 2×): `0x3ee69c0` — **compiled callee matches node outside its 8 relocations (`300 B`, `0` diffs)**.
  - `VecDeque<(User, Vault)>::binary_search_by` (stride `0xd0`, 1×): `0x24cd450` (`0x2c77bb0`) / `0x57f8ff0` (`0x5610500`, `0x5610f90`) — **compiled callee matches node outside its 5 relocations (`477 B`, `0` diffs)**.
  - `IndexMapCore<User, User>::get_index_of` (stride `0x30`, 1×): `0x3ed25b0` — **compiled callee matches node outside its 8 relocations (`290 B`, `0` diffs)**.
  - `BTreeMap<User, SetValZST>::IntoIter::dying_next` (2×): `0x2447f90` / `0x51dc470` — **compiled callee matches node outside its 8 relocations (`938 B`, `0` diffs)**.
  - `<BTreeMap<User, SetValZST> as Drop>::drop` (2×): `0x246e3a0` / `0x5242510` — **compiled callee matches node outside its 1 relocation (`139 B`, `0` diffs)**.
  - `_Unwind_Resume@plt` (1×): `0x63f0a50` — external libunwind PLT thunk.
- **6 `GOTPCREL` (`kind=9`, every slot verified in `.rela.dyn`):**
  - `MultiSigTracker::remove_user` (`0x64e7930` `R_X86_64_RELATIVE` -> `0x3bf12b0`) — **stand-in interface only** (body separately matched in [`RE-001-node115-p06-address-map-remove`](../RE-001-node115-p06-address-map-remove/README.md)).
  - `MultiSigTracker::register_user` (`0x64e7f18` `R_X86_64_RELATIVE` -> `0x3bf1740`) — **stand-in interface only** (body separately matched in [`RE-001-node115-p06-multisig-set`](../RE-001-node115-p06-multisig-set/README.md)).
  - `memcmp` (`0x64dfb50` `R_X86_64_GLOB_DAT` -> `memcmp`) — external libc symbol.
  - `core::option::unwrap_failed` (2×, `0x64df830` `R_X86_64_RELATIVE` -> `0x1680c10`) and `core::panicking::panic_in_cleanup` (`0x64df4c0` `R_X86_64_RELATIVE` -> `0x1680cab`) — Rust core sysroot panic symbols.
- **2 `PC32` (`kind=2`, verified byte-for-byte in both build objects and node `.rela.dyn`/`.rodata`):**
  - `/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/alloc/src/collections/btree/navigate.rs:534:47` (`0x642fbc0` / `0x64a3718`).
  - `/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/alloc/src/collections/btree/navigate.rs:161:36` (`0x642e318` / `0x64a2068`).

Two-build determinism & negative controls (recorded in [`offline.log`](offline.log)):
- Two independent clean offline builds produced byte-identical `bodies.bin` (`5,382 B`, SHA-256 `85a3f8bd3710f9945a6d8d071202510da72c4de805b42af2f1970a352af212e3`) and `records.json`.
- Exhaustive single-byte corruption across all `2,595 × 3 = 7,785` non-relocation bytes rejected.
- Truncated/extended extents, deleted/empty relocations, cross-twin `SimAux`/`LiveAux` swap, panic `Location` line mutation, `R_X86_64_RELATIVE` and `R_X86_64_GLOB_DAT` GOT mutations, caller mutation, `.eh_frame`/LSDA object flips, `unwind_registry` verdict/size/VA mismatches, LFS pointer stub, wrong node SHA-256, and two compiled source-level mutations (`LiveAux([u8; 0xb78])` -> `15` diffs; `MultiSigSelfSigner = 0x12b` -> `1` diff) all rejected.

## Results and limitations

- **Matched `.text` coverage:** `8,073 / 8,073 B` across 3 complete FDEs (`3 × 2,691 B`), `7,785 / 7,785` non-relocation bytes equal (`0` diffs), `72 / 72` relocation fields (`24 × 3`) bound and verified, `6 / 6` inbound callers verified, and `6 / 7` compiled library callees match node `#115` with `0` non-relocation diffs (`IndexMap::hash` `0x4717440` is already registered separately).
- **Unwind verification (`tools/unwind_compare_115.py` & `tools/unwind_registry.py`):**
  - `0x2c77bb0` & `0x5610f90` (`SimAux`): `equal` (`7c829e0bfbaf965b`, FDE `84 B`, LSDA `65 B`, `9` call sites).
  - `0x5610500` (`LiveAux`): `padding` (`0def49125f9faf7e`, identical CIE, personality, LSDA, types, and CFA program; 4 trailing `DW_CFA_nop` bytes emitted solely because `LiveAux` is the final FDE in `cgu.2.rcgu.o`, rounded to 8-byte `.eh_frame` end alignment).
- **Limitations:** The two `MultiSigTracker` domain callees (`remove_user`, `register_user`) use stand-in bodies inside this harness (though both node bodies `0x3bf12b0` and `0x3bf1740` are already independently matched and registered), `IndexMap::hash` (`355 B` build vs `363 B` node) leaves `User::hash` out of line in this harness, and `bodies.bin` holds unplaced relocatable object code rather than a linked image. No progress gate is requested (`exchange.gates.identity` stays `false`).
- **Next concrete question:** Reconstruct the remaining unmatched `Exchange<A>` action handlers in the `0x2c4*`/`0x55*`/`0x56*` bands and wire the matched `convert_to_multi_sig_user` + `MultiSigTracker` pair directly into the production `hl-node` multi-sig execution path.
