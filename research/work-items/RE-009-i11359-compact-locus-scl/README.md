# RE-009 #11359: compact Locus child 2 (`scl`, `SpotClearinghouse`)

- Component ID: `abci`, hl-node #115 root inputs under #11359 (synchronization and validation with the real formats).
- Target release and full SHA-256: Linux x86-64 node #115, `artifacts/node/115/hl-node`, 105,896,032 bytes, `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit: branch `hl-node-compact-locus-scl-115` on `origin/main` (`29e320df48d951a066cddcd40c5c2ae1bf217d54`).
- Claim status: observation for the bindings below, re-derived from the ELF and executed offline via `tools/x86_115.py` by `verify.py`. The Rust reader is independently authored. Real `#115` capture parity and every root-level gate remain open.
- Scope included: the complete compact reader for Locus child `[0.2] scl` (`SpotClearinghouse`, `Locus +0x80`, `0x5f0` bytes, descriptor `0x64793d0`, drop `0x3d12d90`, constructor `0x3bca2d0`, visitor `0x3bca370`) across all 14 top-level children, both empty and populated (all 14 `SpotMeta` children, all 21 `[0.11]` children, all 21 ring-or-tree maps across 19 unique tree iterators, all 9 indexed tables, all 5 vectors, all 6 sets/deques, all 9 tagged/niche options, all 4 enums including the 3-arm niche enum `0x43d9e90`, and all 3 fixed `[T; 2]` arrays).
- Scope excluded: real `#115` checkpoint/capture parity, replay, the 4/19 unread fields on non-empty `[0.1] cls` clearinghouse rows (`RE-009-i11359-compact-locus-cls`), uninitialized `OnceLock` fallback hashing in `[31] hyper_evm` (`RE-009-i11359-compact-hyper-evm`), and any progress gate or byte-window registry change.

## What changed

- `src/hl-node/src/checkpoint_root/locus_scl.rs` (new, `#![forbid(unsafe_code)]`) reads all 14 children of Locus child `[0.2] scl` from a compact Exchange image plus borrowed allocations, reusing `locus_ftr::{Allocs, Map, Sink, at, branch, map, word}`, `address_sets::append_members` (via `Sink::address_set` added to `locus_ftr.rs`), and `node115_rmp_ring_slices::ring_slices`. No `Cargo.toml` or `Cargo.lock` changes.
- `src/hl-node/src/checkpoint_root/locus.rs` wires `children[2] = locus_scl::subtree(&image[SCL..SCL + SCL_LEN], nodes, allocations)`, completing all `16/16` compact Locus children and allowing slot `[0] locus` to materialize.
- `src/hl-node/src/checkpoint_root.rs` registers `mod locus_scl;` and updates `Node115RootReport::fmt` so that a complete `59/59`-slot report formats as `#115 root inputs complete at height <H> (<source>), 59/59 slots present`.
- `src/hl-node/tests/checkpoint_locus_scl.rs` (new, 4 integration tests) plus 3 unit tests in `locus_scl::tests` and updated slot-count assertions in `tests/checkpoint_locus.rs`, `tests/checkpoint_hyper_evm.rs`, and `tests/checkpoint_root.rs` verify:
  - **Before (`29e320df48`)**: raw all-zero compact image had `15/16` Locus children (`locus missing 1/16 children [0.2] scl`) and sealed-header compact image had `58/59` Exchange slots (`abci root unavailable: missing 1/59 slots [0] locus; locus missing 1/16 children [0.2] scl`, `compute_state_root().is_err()`).
  - **After**: raw all-zero compact image has `16/16` Locus children (`[0] locus` present, `58/59` Exchange slots missing only uninitialized `[31] hyper_evm`); sealed-header compact image has **all `16/16` Locus children and all `59/59` Exchange slots**, and `compute_state_root()` yields a 32-byte digest that responds to live `scl` byte mutations while remaining invariant under unread padding, upper option tag dwords, `None` payloads, and clock flag nibbles.
  - Byte-identical BLAKE3 reduction roots matching offline `#115` execution on both the 52-leaf zero `scl` fixture (`27dec27b80b8333dd8726c83bf607c4b7b470444b4f3271025388556f1019c57`) and the 236-leaf fully populated 14-child fixture (`187827268e0cfdc5f9b26cae9755a4c8b5257eddf333584d6a4e0aa200755707`).
  - Tree-backed map parity across all 19 unique tree iterators (including height-1 3-node B-trees) and 18 local-admission negative controls proving malformed inputs leave only `[0.2] scl` (and `[0] locus`) unavailable.

## Evidence

All addresses are ELF VAs, with exact half-open `[start, end)` `.eh_frame` FDE bounds verified against the pinned `#115` binary. `verify.py` uses Python 3 standard library plus repo-local `tools/x86_115.py` and `tools/freeze_snapshot_115.py` (no third-party packages required):

1. Authenticates `artifacts/node/115/hl-node` (`105,896,032` bytes, SHA-256 `a6e2897c...301`), re-runs [RE-009-node115-locus-context-root-captures/verify.py](../RE-009-node115-locus-context-root-captures/verify.py), and binds `captures.tsv` row `0.2` (`scl` at `Locus +0x80`, descriptor `0x64793d0`, visit `0x3bca370`, create `0x3bca2d0`).
2. Verifies exact `.eh_frame` FDE bounds for all 206 functions in the `scl` graph, all 148 descriptors via `R_X86_64_RELATIVE` relocations (`drop`, `size`, `align`, `visit`, `create`), option tag tuples (`0x648e5d8` / `0x648e5e8`), clock thunk `0x3d5e950 -> 0x64df5a0 -> 0x141b1e0`, top-level constructor `0x3bca2d0` (`0x150` B, 14 children), and both enum jump tables (`0x7b1ea8` 5-arm in `0x3bcca10`, `0x7d040c` 7-arm in `0x45049c0`).
3. Executes `#115` `0x3bca2d0` + `0x3bca370` end-to-end via `tools/x86_115.py` across all 14 children (185 native functions enabled for direct execution; only allocator/OOM/free/memcpy/vec-grow, leaf-buffer extend/create, and placeholder drop are hooked):
   - zero `0x5f0`-byte `scl` fixture (`10,209` steps, 52 leaves, BLAKE3 reduction root `27dec27b80b8333dd8726c83bf607c4b7b470444b4f3271025388556f1019c57`);
   - fully populated 14-child ring fixture (`39,457` steps, 236 leaves, BLAKE3 reduction root `187827268e0cfdc5f9b26cae9755a4c8b5257eddf333584d6a4e0aa200755707`);
   - fully populated 14-child tree fixture (`40,346` steps, all 19 unique tree iterators including height-1 3-node B-trees), byte-identical to the ring fixture;
   - unread-gap invariance executed natively on `#115` (`[6]` upper tag dword, `[0.4]` and `[0.11]` bool tail pads, `[9]` clock flag nibble and tail pad).

| Child under `[0.2]` | Offset in `scl` (`+0x80`) | Size | Binary evidence (exact FDEs & descriptors) |
| --- | --- | --- | --- |
| (whole) | `+0x000..+0x5f0` | `0x5f0` B | Descriptor `0x64793d0` (`drop=0x3d12d90`, `size=0x5f0`, `align=8`), create `0x3bca2d0` `[0x3bca2d0, 0x3bca365)` (14 children, `0x150` B), visit `0x3bca370` `[0x3bca370, 0x3bca79b)`. |
| `[0]` `meta` | `+0x010..+0x370` | `0x360` B | Descriptor `0x6475958`, visit `0x3d1cac0` `[0x3d1cac0, 0x3d1cedb)` (14 children): `[0.0]` `Vec<([u64; 2], Time)>` `0x3d674f0` `[0x3d674f0, 0x3d67682)` -> `0x3d1ca50` `[0x3d1ca50, 0x3d1cab5)` + `[u64; 2]` `0x46f47f0` `[0x46f47f0, 0x46f486a)`; `[0.1]` `Vec<0x158B>` `0x3d6b5c0` `[0x3d6b5c0, 0x3d6b758)` -> `0x3d1d470` `[0x3d1d470, 0x3d1d85b)` (13 children, incl. niche `Option<String>` `0x45138f0` `[0x45138f0, 0x4513964)` and niche `Option<0x70B>` `0x4513070` `[0x4513070, 0x45130e4)` -> `0x3d1e680` `[0x3d1e680, 0x3d1e76b)`); `[0.2]` `[u8; 16] -> u64` `0x3c5ef30` `[0x3c5ef30, 0x3c5f2e7)` (iter `0x37c89b0` `[0x37c89b0, 0x37c8bd8)`, writer `0x141ba80` `[0x141ba80, 0x141bb34)`); `[0.3]` `Vec<u64>` `0x3d671b0` `[0x3d671b0, 0x3d67350)`; `[0.4]` bool `0x1419d40` `[0x1419d40, 0x1419deb)`; `[0.5]` `u64 -> unit` `0x3c6c8c0` `[0x3c6c8c0, 0x3c6cc77)`; `[0.6]`, `[0.9]` `BTreeSet<u64>` `0x4510730` `[0x4510730, 0x4510abc)`; `[0.7]` `String -> Address` `0x3c67dc0` `[0x3c67dc0, 0x3c68177)`; `[0.8]` `u64 -> Time` `0x3c6bd80` `[0x3c6bd80, 0x3c6c137)`; `[0.10]` `u64 -> 2-arm enum` `0x3c54a00` `[0x3c54a00, 0x3c54db7)` -> `0x3d25c40` `[0x3d25c40, 0x3d25d10)`; `[0.11]` `0x1d8` B 21-child struct `0x3b84370` `[0x3b84370, 0x3b848fb)` (incl. `[0.11.14]` `0x4428490` `[0x4428490, 0x4428513)` -> `0x3c57350` -> `0x43d3550` -> 3-arm niche enum `0x43d9e90` `[0x43d9e90, 0x43d9fb6)` + `[String; 2]` `0x46f4870` `[0x46f4870, 0x46f48ea)` + 7-arm enum `0x45049c0` `[0x45049c0, 0x4504c63)`, `[0.11.15]` `0x3c60d30` -> `0x3b84070` -> `0x3c66370` + 5-arm enum `0x3bcca10` `[0x3bcca10, 0x3bccc05)`, `[0.11.17..20]` tables `0x46a1300`, `0x46a1ff0`, `0x46a31e0` -> `0x3b83570` + `[0x20B; 2]` `0x46f4a70` `[0x46f4a70, 0x46f4aea)`, `0x46a1d60` -> `0x3b83f80`); `[0.12]` `u64 -> 0xa0B` `0x3c4e0f0` `[0x3c4e0f0, 0x3c4e4a7)` -> `0x3d25240` `[0x3d25240, 0x3d253c9)` (inner maps `0x3c51940`, `0x3c63df0`); `[0.13]` `Address -> String` table `0x46a5350` `[0x46a5350, 0x46a55df)`. |
| `[1]` `user_states` | `+0x370..+0x3b8` | `0x48` B | Descriptor `0x6475980`, indexed table `0x46a2cc0` `[0x46a2cc0, 0x46a2f4f)` (stride `0x70`, Address key `+0x58`, value `+0x00` `0x3d2e1e0` `[0x3d2e1e0, 0x3d2e26d)`: `0x3c632b0` -> `0x3d37ce0`, `0x3c65830` -> `0x37baab0`, `0x37ba370`). |
| `[2]` | `+0x4d0..+0x4f0` | `0x20` B | Descriptor `0x64759a8`, `Date -> (qword, qword)` map `0x3c650b0` `[0x3c650b0, 0x3c65467)` (iter `0x37c4c80` `[0x37c4c80, 0x37c4ea4)`). |
| `[3]` | `+0x4f0..+0x510` | `0x20` B | Descriptor `0x64759d0`, `u64 -> 0x58B` map `0x3c67270` `[0x3c67270, 0x3c67627)` (iter `0x37c9e40` `[0x37c9e40, 0x37ca056)`, value `0x3d38b70` `[0x3d38b70, 0x3d38bfd)`: `0x3c5b6f0`, `0x3c6a340`, `0x4511e20`). |
| `[4]`, `[5]` | `+0x510`, `+0x530` | `0x20` B each | Descriptor `0x64759f8`, `u64 -> qword-and-unit` maps `0x3c6a340` `[0x3c6a340, 0x3c6a6f7)` (iter `0x37c3750` `[0x37c3750, 0x37c3960)`). |
| `[6]` | `+0x000..+0x010` | `0x10` B | Descriptor `0x6475a20`, `Option<u64>` `0x4513df0` `[0x4513df0, 0x4513e66)` (low dword tag `0`/`1`, payload `+0x08`). |
| `[7]` | `+0x5c8..+0x5e0` | `0x18` B | Descriptor `0x6475a48`, `BTreeSet<Address>` `0x4511e20` `[0x4511e20, 0x4512200)`. |
| `[8]` | `+0x550..+0x570` | `0x20` B | Descriptor `0x6475a70`, `Address -> Map<u64, unit>` `0x3c59160` `[0x3c59160, 0x3c59517)` (iter `0x37c3db0` `[0x37c3db0, 0x37c3fd8)`). |
| `[9]` | `+0x5b0..+0x5c8` | `0x18` B | Descriptor `0x64741a0`, `(u64, PackedDateTime)` pair `0x4306a30` `[0x4306a30, 0x4306a95)` (tail `+0x14..+0x18` unread). |
| `[10]` | `+0x5e0..+0x5f0` | `0x10` B | Descriptor `0x6475a98`, niche `Option<(u64, NonZeroU64)>` `0x4513470` `[0x4513470, 0x45134e3)` (`word(+0) == 0` is `None`; `Some` -> `0x4306170` `[0x4306170, 0x43061d5)` with `[0] = +8`, `[1] = +0`). |
| `[11]` | `+0x570..+0x590` | `0x20` B | Descriptor `0x6475ac0`, `u64 -> (Address, u8)` map `0x3c64930` `[0x3c64930, 0x3c64ce7)` (iter `0x37c98f0` `[0x37c98f0, 0x37c9af8)`, value `0x3d1e8b0` `[0x3d1e8b0, 0x3d1e915)`). |
| `[12]` | `+0x590..+0x5b0` | `0x20` B | Descriptor `0x6475ae8`, `Address -> BTreeSet<u64>` map `0x3b836c0` `[0x3b836c0, 0x3b83a77)` (iter `0x37c3960` `[0x37c3960, 0x37c3b7a)`, set `0x4510730`). |
| `[13]` `soh` | `+0x3b8..+0x4d0` | `0x118` B | Descriptor `0x6475b10`, visit `0x3bcd150` `[0x3bcd150, 0x3bcd24b)` (5 lanes): `[0]` `0x46a5b10` `[0x46a5b10, 0x46a5da8)` -> `0x3bccf90` `[0x3bccf90, 0x3bcd023)`, `[1]` `0x46a2280` `[0x46a2280, 0x46a250f)`, `[2]` `0x46a3ec0` `[0x46a3ec0, 0x46a414f)` -> `0x3bcd090` `[0x3bcd090, 0x3bcd147)`, `[3]` `VecDeque<u64>` `0x450e540` `[0x450e540, 0x450e737)`, `[4]` `VecDeque<u64>` `0x450e130` `[0x450e130, 0x450e327)`. |

## Reproduce

From the repository root with Python 3 (stdlib only) and the pinned target:

```sh
python3 -Bu research/work-items/RE-009-i11359-compact-locus-scl/verify.py --check
```

With Rust 1.95.0 offline-locked tests included:

```sh
python3 -Bu research/work-items/RE-009-i11359-compact-locus-scl/verify.py --check --cargo
```

`verify.py` rejects 43 of 43 mutation controls:

- 12 relocation rebindings across top-level `scl` and nested child descriptor visit slots;
- 14 executed `#115` ELF byte edits (2 arity checks returning `ret == 3`, and 12 field/map/table/option/niche/array/iterator/deque edits running cleanly with `ret == 4` and diverging from the expected 14-child tree);
- 17 edits to Rust constants, `Table` geometries, `Map` slot tuples, `locus.rs` child-2 wiring, `checkpoint_root.rs` module wiring, and both head and tail bytes of the pinned 32-byte zero and populated BLAKE3 roots in `tests/checkpoint_locus_scl.rs`.

Output of `verify.py --check` is recorded verbatim in [offline.log](offline.log). All hashes are pinned in [MANIFEST.sha256](MANIFEST.sha256). Static analysis and offline instruction interpretation only: no captured binary was executed natively, and no network, chain data, key, signing, or paid sync was involved.

## Results and limitations

- Compact Locus coverage advances from `15/16 -> 16/16` (all 16 Locus children now have readers).
- Sealed-header compact Exchange root slot coverage advances from `58/59 -> 59/59` (all 59 Exchange slots present on a sealed-header compact image, allowing `Node115RootReport::compute_state_root()` to produce a 32-byte digest). On a raw all-zero compact image, `[31] hyper_evm` remains unavailable (`58/59`) because its `SealedHeader` `OnceLock` state is uninitialized (`0 != 2`).
- Existing honest admission boundaries remain unchanged: non-empty `[0.1] cls` clearinghouse rows still leave 4/19 fields unread (so non-empty `cls` rows return `None`), and `[31] hyper_evm` still returns `None` for uninitialized `OnceLock` caches rather than computing `Header::hash_slow` / `Tx::hash_slow`.
- Real `#115` compact capture parity, replay, and all progress gates remain open; no byte-window registry change or progress gate change is requested.
