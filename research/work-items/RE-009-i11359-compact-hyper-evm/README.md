# RE-009 #11359: compact Exchange root slot 31 (`hyper_evm`)

- Component ID: `abci`, hl-node #115 root inputs under #11359 (synchronization and validation with the real formats).
- Target release and full SHA-256: Linux x86-64 node #115, `artifacts/node/115/hl-node`, 105,896,032 bytes, `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit: branch `hl-node-compact-hyper-evm-hash-slow-115` on `origin/main` (`3d976ce88c3b4bb780f44a9699c9cf3da1d4d705`).
- Claim status: observation for the bindings below, re-derived from the ELF and executed offline via `tools/x86_115.py` by `verify.py`. The Rust reader is independently authored. Real `#115` compact capture parity and replay remain open.
- Scope included: the complete compact reader for Exchange root slot 31 `hyper_evm` (`Exchange +0x1108`, `0x26d8` bytes, descriptor `0x64a8520`, drop `0x5635bb0`, constructor `0x566fe80`, visitor `0x566ff20`) across all 15 children, covering **both cached and lazy `OnceLock` slow-hash paths**:
  - `[1] SealedHeader` and `[2.2]`/`[3.2] Option<SealedHeader>`: cached 32B hash at `+0x309..+0x329` when `once_cell` state `+0x300 == 2` (`COMPLETE`), and lazy `#115` `Header::hash_slow` (`0x43ccd70 -> 0x5baafe0 -> 0x43ccdc0 -> 0x1426dc0 -> 0x1427910` + Keccak-256 `0x633a380`/`0x633a460`) across all 15 required and 8 optional header fields (`base_fee_per_gas`, `withdrawals_root`, `blob_gas_used`, `excess_blob_gas`, `parent_beacon_block_root`, `requests_hash`, `block_access_list_hash`, `slot_number`) when `+0x300 == 0` (`INCOMPLETE`);
  - 5-arm `Tx` rows inside `[2.0.0]`/`[3.0.0]` (`0x43087c0`/`0x3ef3bd0`): cached 32B hash when `std::sync::OnceLock` futex state `== 0` (`COMPLETE`), and lazy 5-arm `Tx::hash_slow` (`0x43504c1`/`0x43503e6`/`0x435042f`/`0x4350553`/`0x435050a` -> `0x5c87d50` -> Legacy `0x14326a0`, EIP-2930 `0x432a100`, EIP-1559 `0x4329d90`, EIP-4844 `0x43296b0`, EIP-7702 `0x4329a20`, including 128-bit EIP-155 `v`, `AccessList`, `blob_versioned_hashes`, and `SignedAuthorization` with `y_parity < 0x100`) when state `== 3` (`INCOMPLETE`).
- Scope excluded: non-quiescent/corrupt `OnceCell`/`OnceLock` states (`once_cell` state `!= 0, 2`; `std::sync::OnceLock` state `!= 0, 3`, which return `None` locally), any real `#115` checkpoint capture parity, and replay.

## What changed

- `src/hl-node/src/checkpoint_root/hyper_evm.rs` (`#![forbid(unsafe_code)]`, 0 new external crates, using existing `evm::keccak256`) implements `#115`-exact pure-Rust RLP + Keccak-256 `Header::hash_slow` (all 15 required + 8 optional London/Shanghai/Cancun/Prague/Amsterdam header fields) and all 5 arms of `Tx::hash_slow` (Legacy/EIP-2930/EIP-1559/EIP-4844/EIP-7702) alongside the existing 15-child compact reader and fail-closed `OnceCell`/`OnceLock` state admission. No `Cargo.toml`, `Cargo.lock`, or `checkpoint_root.rs` changes.
- `src/hl-node/tests/checkpoint_hyper_evm.rs` (6 integration tests) plus 4 unit tests in `hyper_evm::tests` cover:
  - raw all-zero compact Exchange image now materializing **all `59/59` Exchange root slots** (`58/59 -> 59/59`, `compute_state_root().is_ok()`), with `[1]`, `[2.2]`, and `[3.2]` all computing `ZERO_HEADER_HASH = c3bd2d00745c03048a5616146a96f5ff78e54efb9e5b04af208cdaff6f3830ee` and exact `#115` 32-byte BLAKE3 reduction root `4d9c173c4d8676b4cc7d3976af74d1d28e6e67d451f762c0b85ccca0f31afaf2`, alongside sealed-empty parity;
  - full unsealed `Header::hash_slow` + 5-arm `Tx::hash_slow` fixture matching `#115` end-to-end (exact 32-byte BLAKE3 reduction root `6a0c710e009a3f7fcea8b8cf4d26821bc18d179178fad93d6e83c3d3fdc8194a` and 23-field header hash `7a835d0900f273b83136e16dab63152b4f688f44b8cf6cdb001e83ff5e04c60d`): all 8 optional header fields + 256-bit `difficulty` + 60B `extra_data`, `Option::Some(Header)` tags `1` and `0` with 1B `<0x80` and `>=0x80` `extra_data`, and 8 unsealed `Tx` rows covering all 5 arms (Legacy `cid=Some(999)` Call, Legacy `cid=None` Create, Legacy `cid=Some(u64::MAX)` 128-bit `v` carry, EIP-2930, EIP-1559 Call & Create, EIP-4844 with `AccessList` + `blobs`, EIP-7702 with `AccessList` + `SignedAuthorization` including `y_parity = 0x85 >= 0x80`), pre-sealed vs unsealed parity, unread-gap invariance, and per-field header sensitivity across all 8 optional fields;
  - populated 15-child ring and tree-backed map parity (`[0.1]` height-1 3-node B-tree, `[2.0.0]` leaf B-tree, `[9]` leaf B-tree);
  - 30 negative controls across corrupt `OnceCell`/`OnceLock` states (`1`, `3`, `4` for `once_cell`; `1`, `2`, `4` for `OnceLock`), invalid `Option<SealedHeader>`/`Header`/`TxKind`/Legacy `chain_id`/`Signature.y_parity`/`SignedAuthorization.y_parity >= 0x100` discriminants, missing heap buffers, invalid bool/`Option<u64>`/`VecDeque`/`BTreeSet` shapes.
- `src/hl-node/tests/{checkpoint_root,checkpoint_locus,checkpoint_locus_scl}.rs`: updated only the stale raw-zero assertions that previously expected `[31] hyper_evm` to remain missing on a raw all-zero compact image (preserving all existing 32-byte root pins).

For a raw all-zero compact Exchange image the report now ends:

```text
#115 root inputs complete at height 41 (compact Exchange image), 59/59 slots present
```

## Evidence

All addresses are ELF VAs, with exact half-open `[start, end)` `.eh_frame` FDE bounds verified against the pinned `#115` binary. `verify.py` uses Python 3 standard library plus repo-local `tools/x86_115.py`, `tools/abci_hash_slots_115.py`, and `tools/freeze_snapshot_115.py` (no third-party packages required):

1. Authenticates `artifacts/node/115/hl-node` (`105,896,032` bytes, SHA-256 `a6e2897c...301`) and binds root slot 31 via `tools/abci_hash_slots_115.py` (`Exchange +0x1108`, size `0x26d8`, descriptor `0x64a8520`, drop `0x5635bb0`, visit `0x566ff20`, create `0x566fe80`).
2. Verifies exact `.eh_frame` FDE bounds for all **138 functions** in the `hyper_evm` + `OnceCell` + `futex::Once` + `Header::hash_slow` + 5-arm `Tx::hash_slow` + OpenSSL Keccak-256 graph, all **52 descriptors**, all **6 `OnceCell`/`OnceLock` closure vtables** (`0x6487df8`, `0x6487610`, `0x64874d0`, `0x64874f8`, `0x6487638`, `0x6487660`), all **3 `BufMut` vtables** (`0x63f44f0`, `0x63f4ad0`, `0x64851b8`), all **21 `OnceCell`/`OnceLock`/`hash_slow`/Keccak GOT slots** via `R_X86_64_RELATIVE` relocations, option tag tuples (`0x648e5d8`/`0x648e5e8`), jump tables `0x7bec2c` (`0x3ef3bd0`), `0x93f738` (`0x5baafe0`), and `0x947eac` (`0x5c87d50`), and the static descriptor/length sites of `0x3716040` (matching [RE-009-node115-abci-root-array2048](../RE-009-node115-abci-root-array2048/README.md)).
3. Executes `#115` `0x566fe80` + `0x566ff20` end-to-end via a local `HashMachine(tools/x86_115.Machine)` subclass across all 15 children (**136 native functions enabled for direct execution**, including real `OnceCell::initialize`, `Finish::drop`, `futex::Once::call`, `Header::hash_slow`, all 5 arms of `Tx::hash_slow`, and OpenSSL Keccak-256 `SHA3_absorb`/`keccak_f1600`/`SHA3_squeeze` — zero hooks on any `OnceLock`, RLP, or Keccak function; only allocator/OOM/free/memcpy/memset/vec-grow, placeholder drop, leaf buffer creation, and SSE2 `paddq` helper `0x3716040` are hooked):
   - raw all-zero `0x26d8` image (`67,238` steps; computes `ZERO_HEADER_HASH` on `[1]`, `[2.2]`, `[3.2]`, finalizes `OnceCell` states `0 -> 2`, exact BLAKE3 reduction root `4d9c173c4d8676b4cc7d3976af74d1d28e6e67d451f762c0b85ccca0f31afaf2`);
   - sealed-header empty fixture (`4,459` steps);
   - fully populated 15-child cached ring fixture (`11,319` steps);
   - fully populated 15-child cached tree fixture (`11,523` steps, including height-1 3-node B-trees on `[0.1]` and `[8]`, leaf B-trees on `[2.0.0]` and `[9]`) producing an identical tree to the ring fixture;
   - full unsealed `Header::hash_slow` + 5-arm `Tx::hash_slow` fixture (`165,177` steps; exact BLAKE3 reduction root `6a0c710e009a3f7fcea8b8cf4d26821bc18d179178fad93d6e83c3d3fdc8194a`, finalizes `[1]`/`[2.2]`/`[3.2]` `OnceCell` `0 -> 2` and all 8 `Tx` `OnceLock` `3 -> 0`);
   - pre-sealed vs unsealed parity (`6,673` steps, byte-identical 15-child tree and 32-byte BLAKE3 reduction root);
   - unread-gap mutation invariance on both cached and unsealed fixtures.

| Child under `[31]` | Offset in `hyper_evm` (`+0x1108`) | Size | Binary evidence (exact FDEs & descriptors) |
| --- | --- | --- | --- |
| (whole) | `+0x0000..+0x26d8` | `0x26d8` B | Descriptor `0x64a8520` (`drop=0x5635bb0`, `size=0x26d8`, `align=8`), create `0x566fe80` `[0x566fe80, 0x566ff1c)` (15 children, `0x168` B), visit `0x566ff20` `[0x566ff20, 0x5670341)`. |
| `[0]` | `+0x0000..+0x1b40` | `0x1b40` B | Descriptor `0x64ab728`, create `0x52090b0` `[0x52090b0, 0x52090fd)`, visit `0x5209100` `[0x5209100, 0x520925a)`: `[0.0]` `0x4d3e890` `[0x4d3e890, 0x4d3e9a2)` (`Some` tag 1 wrapping three `0x810` B LtHash records at `+0xf8`, `+0xa00`, `+0x1308` via `0x39168d0` `[0x39168d0, 0x3916955)` -> `0x3714d60` `[0x3714d60, 0x3714dec)` -> `0x3716040` `[0x3716040, 0x3716277)`); `[0.1]` `+0x1b20` `B256 -> B256` ring-or-tree map `0x4da08e0` `[0x4da08e0, 0x4da0c97)` (iterator `0x513ee80` `[0x513ee80, 0x513f0a5)`, slots `(0x2c0, 0x0, 0x160, 0x20, 0x2ca, 0x2d0)`). |
| `[1]` | `+0x1b40..+0x1eb8` | `0x378` B | Descriptor `0x64ab750`, create thunk `0x4305840` `[0x4305840, 0x4305846)`, visit `0x4305850` `[0x4305850, 0x4305955)`: `once_cell` state word at `+0x300 == 2` -> 32B cached hash at `+0x309..+0x329`; `0` -> `0x43ccd70` `[0x43ccd70, 0x43ccdb7)` -> `0x5baafe0` `[0x5baafe0, 0x5bab294)` (`Finish::drop` `0x5baaef0` `[0x5baaef0, 0x5baafdd)`) -> vtable `0x6487df8` (`0x43ccdc0` `[0x43ccdc0, 0x43cce01)`) -> `Header::hash_slow` `0x1426dc0` `[0x1426dc0, 0x1426f96)` -> RLP `0x1427910` `[0x1427910, 0x1427e74)` / len `0x14268e0` `[0x14268e0, 0x1426c3c)` / `U256` `0x14275e0` `[0x14275e0, 0x142772b)` + OpenSSL Keccak-256 `0x633a380` `[0x633a380, 0x633a460)` / `0x633a460` `[0x633a460, 0x633a4d2)` / `0x633a000` `[0x633a000, 0x633a2d8)` / `0x633a2e0` `[0x633a2e0, 0x633a363)`. |
| `[2]`, `[3]` | `+0x1ec8`, `+0x2278` | `0x3b0` B each | Descriptor `0x64ab778`, create `0x43ca200` `[0x43ca200, 0x43ca251)`, visit `0x43ca260` `[0x43ca260, 0x43ca2f3)` (3-lane runner `0x41adc70` `[0x41adc70, 0x41ade81)`): `[0]` `+0x378` `0x4305710` `[0x4305710, 0x4305775)` (`Address -> Vec<0x160B>` map `0x3c53740` `[0x3c53740, 0x3c53af7)` / iterator `0x37c3960` `[0x37c3960, 0x37c3b7a)` + `Vec` `0x3d679d0` `[0x3d679d0, 0x3d67b68)` + row `0x3d3bcc0` `[0x3d3bcc0, 0x3d3bd25)` + 5-arm `Tx` `0x43087c0` `[0x43087c0, 0x430888a)` / `0x3ef3bd0` `[0x3ef3bd0, 0x3ef3cbb)` table `0x7bec2c` -> slow thunks `0x43504c1`/`0x43503e6`/`0x435042f`/`0x4350553`/`0x435050a` -> `futex::Once::call` `0x5c87d50` `[0x5c87d50, 0x5c87f6c)` -> Legacy `0x14326a0` `[0x14326a0, 0x14328b3)`, EIP-2930 `0x432a100` `[0x432a100, 0x432a467)`, EIP-1559 `0x4329d90` `[0x4329d90, 0x432a0f7)`, EIP-4844 `0x43296b0` `[0x43296b0, 0x4329a18)`, EIP-7702 `0x4329a20` `[0x4329a20, 0x4329d87)` + `SignedAuthorization` `0x143b2e0` `[0x143b2e0, 0x143b499)` / `0x143cf80` `[0x143cf80, 0x143d107)`, plus qword `+0x20`); `[1]` `+0x3a0` reversed qword pair `0x46f4560` `[0x46f4560, 0x46f4611)`; `[2]` `+0x000` niche `Option<SealedHeader>` `0x45141f0` `[0x45141f0, 0x4514262)` (dword tag `2` is `None`, `0`/`1` is `Some` via `0x4305850`). |
| `[4]`, `[7]`, `[10]`, `[14]` | `+0x26d0..+0x26d3` | `1` B each | Descriptor `0x64a8458`, bool leaf writer `0x1419d40` `[0x1419d40, 0x1419deb)`. |
| `[5]` | `+0x2628..+0x2640` | `0x18` B | Descriptor `0x64ab7a0`, `Vec<(B256, Address)>` visitor `0x5aba2a0` `[0x5aba2a0, 0x5aba4b3)`, stride `0x38`, elem `0x37c2a20` `[0x37c2a20, 0x37c2a85)`. |
| `[6]`, `[12]` | `+0x2640` (`Vec`), `+0x2658` (`VecDeque`) | `0x18` B / `0x20` B | Descriptors `0x64ab7c8` (`0x5aba4c0` `[0x5aba4c0, 0x5aba6d3)`) and `0x64ab840` (`0x57b9c00` `[0x57b9c00, 0x57b9e96)`), stride `0xc0`, elem `0x37bed40` `[0x37bed40, 0x37bee61)` (6-lane runner `0x41ade90` `[0x41ade90, 0x41ae279)`): `[5]` `+0x28` `Option<0x58B>` `0x4514b70` `[0x4514b70, 0x4514be3)` (`qword == 0` is `None`) -> `0x44fe2f0` `[0x44fe2f0, 0x44fe3e2)` (5-lane runner `0x41ad070` `[0x41ad070, 0x41ad3bf)`) including raw `Bytes` `0x141bed0` `[0x141bed0, 0x141bef3)` -> `0x141a8c0` `[0x141a8c0, 0x141a9f7)`. |
| `[8]` | `+0x2698..+0x26b0` | `0x18` B | Descriptor `0x64ab7f0`, `BTreeSet<(u8, u64)>` visitor `0x53306b0` `[0x53306b0, 0x5330b15)`, elem `0x586a0b0` `[0x586a0b0, 0x586a156)`. |
| `[9]` | `+0x2678..+0x2698` | `0x20` B | Descriptor `0x64a8728`, `Address -> qword-and-unit` map `0x4da2e60` `[0x4da2e60, 0x4da3217)` (iterator `0x5133940` `[0x5133940, 0x5133b54)`, slots `(0x0, 0x60, 0x8, 0x8, 0x13e, 0x140)`, value `0x43c6a50` `[0x43c6a50, 0x43c6ab5)`). |
| `[11]` | `+0x26b0..+0x26d0` | `0x20` B | Descriptor `0x64ab818`, 32-byte raw leaf writer `0x141b7c0` `[0x141b7c0, 0x141b886)`. |
| `[13]` | `+0x1eb8..+0x1ec8` | `0x10` B | Descriptor `0x64a8340`, `Option<u64>` visitor `0x4d3ebe0` `[0x4d3ebe0, 0x4d3ecf2)` (dword tag `0`/`1`, payload `+0x08`). |

## Reproduce

From the repository root with Python 3 (stdlib only) and the pinned target:

```sh
python3 -Bu research/work-items/RE-009-i11359-compact-hyper-evm/verify.py --check
```

With Rust 1.95.0 offline-locked tests included:

```sh
python3 -Bu research/work-items/RE-009-i11359-compact-hyper-evm/verify.py --check --cargo
```

`verify.py` rejects 60 of 60 mutation controls:

- 16 relocation rebindings across top-level/child descriptor visit slots, `OnceCell`/`OnceLock` closure vtables, `Header::hash_slow`/`Header` RLP/`futex::Once::call`, and Keccak `SHA3_absorb` GOT slots;
- 20 executed `#115` ELF byte edits (2 arity checks returning `ret == 3`, 10 layout/field/map/element offset edits running cleanly with `ret == 4` and diverging on the cached fixtures, and 8 live edits inside `Header` RLP `slot_number`, `Header::hash_slow` Keccak domain padding `0x01 -> 0x06`, Legacy EIP-155 `+35 -> +37`, all 4 typed `Tx` EIP-2718 prefixes `1..=4`, and `SignedAuthorization` `y_parity` offset `0x80 -> 0x20` running cleanly with `ret == 4` and diverging on the unsealed fixture);
- 24 Rust source & test pin edits (20 constants, map slot tuples, header/tx/auth offsets, and `checkpoint_root.rs` wiring, plus 4 head+tail byte mutations on the pinned 32-byte `#115` BLAKE3 reduction roots `RAW_ZERO_SLOT31_ROOT` and `UNSEALED_FIXTURE_SLOT31_ROOT` in `tests/checkpoint_hyper_evm.rs`).

Output of `verify.py --check` is recorded verbatim in [offline.log](offline.log). All hashes are pinned in [MANIFEST.sha256](MANIFEST.sha256). Static analysis and offline instruction interpretation only: no captured binary was executed natively, and no network, chain data, key, signing, or paid sync was involved.

## Results and limitations

- Compact Exchange root slots with readers: **all `59/59` Exchange root slots** (and all `16/16` `[0] locus` children) now materialize even on a **raw all-zero compact Exchange image** (`58/59 -> 59/59`), with `compute_state_root().is_ok()` succeeding on both raw-zero and sealed compact Exchange images.
- Lazy `OnceLock` admission boundary: quiescent initialized (`once_cell` state `2`, `OnceLock` state `0`) and quiescent uninitialized (`once_cell` state `0`, `OnceLock` state `3`) slots both produce exact `#115` hashes; non-quiescent/corrupt states (`once_cell` `1`/`3`/`>=4`, `OnceLock` `1`/`2`/`>=4`) and malformed discriminants/buffers fail closed to `None`.
- Real `#115` compact capture parity and replay remain open.
- No byte-window registry change, and no progress gate change is requested.
