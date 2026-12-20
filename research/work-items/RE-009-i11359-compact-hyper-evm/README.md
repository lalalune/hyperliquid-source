# RE-009 #11359: compact Exchange root slot 31 (`hyper_evm`)

- Component ID: `abci`, hl-node #115 root inputs under #11359 (synchronization and validation with the real formats).
- Target release and full SHA-256: Linux x86-64 node #115, `artifacts/node/115/hl-node`, 105,896,032 bytes, `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit: branch `hl-node-compact-hyper-evm-root-115` on `origin/main` (`342d48f6eb819fbb6dfc160ccbd7540aad22dc5a`).
- Claim status: observation for the bindings below, re-derived from the ELF and executed offline via `tools/x86_115.py` by `verify.py`. The Rust reader is independently authored. Root slot 0 (`locus`) and every root-level gate remain open.
- Scope included: the complete compact reader for Exchange root slot 31 `hyper_evm` (`Exchange +0x1108`, `0x26d8` bytes, descriptor `0x64a8520`, drop `0x5635bb0`, constructor `0x566fe80`, visitor `0x566ff20`) across all 15 children under cached-hash admission for the lazy `OnceLock` fields (`[1] SealedHeader`, `[2.2]/[3.2] Option<SealedHeader>`, and 5-arm `Tx` rows inside `[2.0.0]/[3.0.0]`).
- Scope excluded: lazy `Header::hash_slow` (`0x43ccd70`) and 5-arm `Tx::hash_slow` (`0x43504c1`, `0x43503e6`, `0x435042f`, `0x4350553`, `0x435050a`) RLP+Keccak256 fallback paths when a `OnceLock` cache is uninitialized (the reader returns `None` locally instead), root slot 0 `locus`, any `#115` state root value, real checkpoint parity, and replay.

## What changed

- `src/hl-node/src/checkpoint_root/hyper_evm.rs` (new, `#![forbid(unsafe_code)]`) reads all 15 children of root slot 31 `hyper_evm` from a compact Exchange image plus borrowed allocations, reusing `locus_ftr::{Map, Sink, at, branch, map, word}` and `node115_rmp_ring_slices::ring_slices`. No `Cargo.toml` or `Cargo.lock` changes.
- `src/hl-node/src/checkpoint_root.rs` registers `mod hyper_evm;` and chains `hyper_evm::rows(image, allocations)` into the root reduction rows.
- `src/hl-node/tests/checkpoint_hyper_evm.rs` (new, 4 integration tests) plus 3 unit tests in `hyper_evm::tests` cover:
  - raw all-zero compact image (`57/59` slots, because `[1]` has uninitialized `OnceLock` state `0 != 2` so `[31] hyper_evm` is honestly rejected locally) vs sealed-header empty compact image (`58/59` slots, leaving only `[0] locus` missing);
  - fully populated 15-child ring fixture exercising all 3 inline LtHash records, wrapped `B256 -> B256` ring map, cached `SealedHeader`, both block queues (all 5 `Tx` enum tags `0..=4`, reversed qword pair, `Option<SealedHeader>` `Some` and `None`), all 4 bool flags, `Vec<(B256, Address)>`, `Vec<0xc0B>` (`None` and `Some` with non-UTF-8 raw `Bytes`), height-1 3-node `BTreeSet<(u8, u64)>`, wrapped `Address -> qword-and-unit` ring map, 32-byte raw leaf, wrapped `VecDeque<0xc0B>`, `Option<u64>` `Some`, and invariance under unread gap bytes;
  - tree-backed map parity for all three maps (`[0.1]` height-1 3-node B-tree, `[2.0.0]` leaf B-tree, `[9]` leaf B-tree) producing identical digests to the ring fixture;
  - 12 local-admission and corruption negative controls (uninitialized `[1]`/`[2.2]` `SealedHeader`, uninitialized `Tx` cache state `!= 0` for all 5 tags, out-of-range `Tx` tag `5`, bool `> 1`, `[13]` `Option<u64>` tag `> 1`, `VecDeque` `head >= 2*cap`, cyclic/duplicate `BTreeSet`, null non-empty `Vec`/`Bytes`).

For a sealed-header empty compact image the report now ends:

```text
abci root unavailable: missing 1/59 slots [0] locus; locus missing 1/16 children [0.2] scl
```

## Evidence

All addresses are ELF VAs, with exact half-open `[start, end)` `.eh_frame` FDE bounds verified against the pinned `#115` binary. `verify.py` uses Python 3 standard library plus repo-local `tools/x86_115.py`, `tools/abci_hash_slots_115.py`, and `tools/freeze_snapshot_115.py` (no third-party packages required):

1. Authenticates `artifacts/node/115/hl-node` (`105,896,032` bytes, SHA-256 `a6e2897c...301`) and binds root slot 31 via `tools/abci_hash_slots_115.py` (`Exchange +0x1108`, size `0x26d8`, descriptor `0x64a8520`, drop `0x5635bb0`, visit `0x566ff20`, create `0x566fe80`).
2. Verifies exact `.eh_frame` FDE bounds for all 79 functions in the `hyper_evm` graph, all 52 descriptors via `R_X86_64_RELATIVE` relocations (`drop`, `size`, `align`, `visit`, `create`), option tag tuples (`0x648e5d8` / `0x648e5e8`), the 5-arm `Tx` jump table `0x7bec2c` inside `0x3ef3bd0`, and the static descriptor/length sites of the 2048-byte array helper `0x3716040` (matching [RE-009-node115-abci-root-array2048](../RE-009-node115-abci-root-array2048/README.md)).
3. Executes `#115` `0x566fe80` + `0x566ff20` end-to-end via `tools/x86_115.py` across all 15 children (76 native functions enabled for direct execution; only allocator/OOM/free/memcpy/vec-grow, placeholder drop, leaf buffer creation, and the SSE2 `paddq` helper `0x3716040` are hooked):
   - sealed-header empty fixture (`4,459` steps);
   - fully populated 15-child ring fixture (`11,319` steps);
   - fully populated 15-child tree fixture (`11,523` steps, including height-1 3-node B-tree on `[0.1]` and `[8]`, leaf B-trees on `[2.0.0]` and `[9]`) producing an identical tree to the ring fixture;
   - unread-gap mutation invariance (`[0]` gaps `+0x00..+0xf8`, `+0x908..+0xa00`, `+0x1210..+0x1308`, `+0x1b18..+0x1b20`, and `[1]` header prefix `+0x000..+0x300`);
   - 7/7 uninitialized `OnceLock` negative controls proving that uninitialized `[1]` (`state != 2`), `[2.2]` (`state != 2`), and each of the 5 `Tx` tags `0..=4` (`state != 0`) invoke the exact native lazy hash initializers (`0x43ccd70`, `0x43504c1`, `0x43503e6`, `0x435042f`, `0x4350553`, `0x435050a`).

| Child under `[31]` | Offset in `hyper_evm` (`+0x1108`) | Size | Binary evidence (exact FDEs & descriptors) |
| --- | --- | --- | --- |
| (whole) | `+0x0000..+0x26d8` | `0x26d8` B | Descriptor `0x64a8520` (`drop=0x5635bb0`, `size=0x26d8`, `align=8`), create `0x566fe80` `[0x566fe80, 0x566ff1c)` (15 children, `0x168` B), visit `0x566ff20` `[0x566ff20, 0x5670341)`. |
| `[0]` | `+0x0000..+0x1b40` | `0x1b40` B | Descriptor `0x64ab728`, create `0x52090b0` `[0x52090b0, 0x52090fd)`, visit `0x5209100` `[0x5209100, 0x520925a)`: `[0.0]` `0x4d3e890` `[0x4d3e890, 0x4d3e9a2)` (`Some` tag 1 wrapping three `0x810` B LtHash records at `+0xf8`, `+0xa00`, `+0x1308` via `0x39168d0` `[0x39168d0, 0x3916955)` -> `0x3714d60` `[0x3714d60, 0x3714dec)` -> `0x3716040` `[0x3716040, 0x3716277)`); `[0.1]` `+0x1b20` `B256 -> B256` ring-or-tree map `0x4da08e0` `[0x4da08e0, 0x4da0c97)` (iterator `0x513ee80` `[0x513ee80, 0x513f0a5)`, slots `(0x2c0, 0x0, 0x160, 0x20, 0x2ca, 0x2d0)`). |
| `[1]` | `+0x1b40..+0x1eb8` | `0x378` B | Descriptor `0x64ab750`, create thunk `0x4305840` `[0x4305840, 0x4305846)`, visit `0x4305850` `[0x4305850, 0x4305955)`: `OnceLock` state word at `+0x300 == 2` -> 32B cached hash at `+0x309..+0x329`; `!= 2` calls `0x43ccd70` `[0x43ccd70, 0x43ccdb7)`. |
| `[2]`, `[3]` | `+0x1ec8`, `+0x2278` | `0x3b0` B each | Descriptor `0x64ab778`, create `0x43ca200` `[0x43ca200, 0x43ca251)`, visit `0x43ca260` `[0x43ca260, 0x43ca2f3)` (3-lane runner `0x41adc70` `[0x41adc70, 0x41ade81)`): `[0]` `+0x378` `0x4305710` `[0x4305710, 0x4305775)` (`Address -> Vec<0x160B>` map `0x3c53740` `[0x3c53740, 0x3c53af7)` / iterator `0x37c3960` `[0x37c3960, 0x37c3b7a)` + `Vec` `0x3d679d0` `[0x3d679d0, 0x3d67b68)` + row `0x3d3bcc0` `[0x3d3bcc0, 0x3d3bd25)` + 5-arm `Tx` `0x43087c0` `[0x43087c0, 0x430888a)` / `0x3ef3bd0` `[0x3ef3bd0, 0x3ef3cbb)` table `0x7bec2c`, plus qword `+0x20`); `[1]` `+0x3a0` reversed qword pair `0x46f4560` `[0x46f4560, 0x46f4611)`; `[2]` `+0x000` niche `Option<SealedHeader>` `0x45141f0` `[0x45141f0, 0x4514262)` (dword tag `2` is `None`). |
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

`verify.py` rejects 34 of 34 mutation controls:

- 10 relocation rebindings across top-level and child descriptor visit slots;
- 12 executed `#115` ELF byte edits (2 arity checks returning `ret == 3`, 9 field/map/element offset edits running cleanly with `ret == 4` and diverging from the expected 15-child tree, and 1 `Option<SealedHeader>` `None`-tag edit redirecting `[3.2]` into `0x43ccd70`);
- 12 edits to Rust constants, map slot tuples, `Tx` cache offsets, and `checkpoint_root.rs` slot-31 wiring.

Output of `verify.py --check` is recorded verbatim in [offline.log](offline.log). All hashes are pinned in [MANIFEST.sha256](MANIFEST.sha256). Static analysis and offline instruction interpretation only: no captured binary was executed natively, and no network, chain data, key, signing, or paid sync was involved.

## Results and limitations

- Compact Exchange root slots with readers: on a sealed-header compact image, `58/59` slots are known (leaving only `1/59` slot `[0] locus` missing). On a raw all-zero compact image, `[1]` has uninitialized `OnceLock` state `0 != 2`, so `[31] hyper_evm` returns `None` locally (`57/59` slots).
- Lazy `OnceLock` admission boundary: any uninitialized `SealedHeader` (`state != 2`) or uninitialized 5-arm `Tx` hash (`state != 0`) returns `None` rather than computing `Header::hash_slow` / `Tx::hash_slow` RLP+Keccak256.
- `compute_state_root` still refuses because `[0] locus` remains incomplete (`[0.2] scl` plus 4/19 unread fields on non-empty `[0.1] cls`), so no `#115` state root value is produced or claimed.
- Real `#115` compact capture parity remains open.
- No byte-window registry change, and no progress gate change is requested.
