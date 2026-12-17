# RE-010 (#3924) · Node #115 `action-dispatch` independent GOT, PLT, `.rodata`, and peer-FDE placements

Component: `action-dispatch` (GitHub issue #3924).
Target binary: Linux x86-64 `hl-node` #115, `artifacts/node/115/hl-node` (`105,896,032` bytes), SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All addresses are unrebased ELF virtual addresses. No captured binary is executed.

## Question

Across existing relocation-qualified first-party `RE-010-*` `action-dispatch` windows in
`research/byte-windows.json`, which relocations resolve uniquely and independently from ELF dynamic
tables (`.rela.dyn`, `.rela.plt`, `.dynsym`, `.plt`), registered peer FDEs in
`research/byte-windows.json`, and clean-room compiler-emitted `.rodata` jump tables / constants
without reading target instruction displacements as an oracle?

## Independent derivation rules

[rebuild.py](rebuild.py) performs deterministic double offline clean-room rebuilds (`rustc +1.95.0`,
`--offline`, zero byte transplantation) of the three `.rodata`-bearing `action-dispatch` source sets
(`RE-010-node115-classifier-body`, `RE-010-node115-special-addresses`, and
`RE-010-node115-dispatch-switches`), verifies both builds agree byte-for-byte with every archived
unplaced compiler body in `research/byte-windows.json`, and derives placement destinations strictly
from five independent rules:

1. **Unique `.rela.dyn` `R_X86_64_GLOB_DAT` slots** (`142` placements): verified against `.dynsym`/`.dynstr`
   (`memcmp` `0x64dfb50`, `memcpy` `0x64df508`, `memmove` `0x64df568`).
2. **Unique `.rela.plt` / `.plt` stubs** (`72` placements): verified by decoding each `.plt` stub's
   `jmp qword ptr [rip + disp]` targeting its `.rela.plt` GOT slot (`_Unwind_Resume@plt` `0x63f0a50`).
3. **Unique `.rela.dyn` `R_X86_64_RELATIVE` GOT slots for uniquely registered FDEs** (`170` placements):
   exact registered FDE start VA in `research/byte-windows.json` with a sole `R_X86_64_RELATIVE` slot
   in `.rela.dyn` (`panic_in_cleanup` `0x64df4c0`, `panic_bounds_check` `0x64df620`,
   `raw_vec::handle_error` `0x64df498`, `_rjem_malloc` `0x64df480`, `_rjem_sdallocx` `0x64df4a0`,
   `batch_reduction_flag` `0x64e8e28`, `action-wire::public` `0x64e0ad8`, `special_keys` `0x64e7140`).
4. **Unique registered peer FDEs in `research/byte-windows.json`** (`278` placements = `223` direct peer
   FDEs + `55` `central` switch arm handlers): `alias_override`/`resolve` (`0x2a8ab70`),
   `check_frozen` (`0x2c202b0`), `action-dispatch` address-hash `IndexMap::hash` (`0x4717440`),
   `sub_account_owner` (`0x2c00d20`), `timed_sub_account_owner` (`0x54edf00`), `clock` (`0x5c842e0`),
   and `55` `Central::<method>` arm handlers uniquely matched from `src/action-dispatch/src/dispatch.rs`
   to registered `action-dispatch` central FDEs in `research/byte-windows.json`.
5. **Unique `.rodata` jump tables & constants from clean-room rebuilds** (`23` placements = `3` jump
   tables + `20` constants):
   - Sole `.rodata` jump tables matching the exact compiled relative-offset vector: `classify`
     (`0x79afb0`, 92 entries), `central` (`0x609f00`, 92 entries), and `special_keys` (`0x7c7548`,
     30 entries).
   - `20` unique `.LCPI` 16-byte SSE constants and 20-byte special-address constants in `special_keys`
     (`0x4200a50`) occurring exactly once in target `.rodata`.

## Results

- **Windows scanned (`RE-010-*` aligned first-party `action-dispatch`)**: `117`
- **Windows upgraded**: **`85`** (`99,930` total bytes; `32` windows with no independently unique target left untouched)
- **Relocations placed**: **`685`** (`0` mismatches, `100.0%` precision)
- **Residual relocations honestly retained masked**: `564`
- **Raw-equal bytes (upgraded set)**: `95,296 -> 97,865` (**`+2,569` raw-equal bytes**)
- **Newly 100% raw-equal first-party `action-dispatch` windows**: **`1`** (`node115-fp-action-dispatch-classify-36c30f0`, `133` B, `2/2` relocations placed, `relocations: null`)
- Every upgraded entry preserves its original `research/byte-windows.json` registration verbatim under `prior_candidate`.
- This packet changes no coverage extent, adds no new FDE range, and leaves `action-dispatch` `identity=false`.

## Residual gaps (honestly kept open)

- **Multi-occurrence `.rodata` constants** in `special_keys` (`0x4200a50`, e.g. `0x00..dead` with 5 `.rodata` occurrences) are skipped and listed in `skipped_multi_occurrence_rodata_constants`.
- **Multi-CGU `.data.rel.ro` `Location` structs** (e.g. `indexmap/src/map.rs:762:26` with 5 `.data.rel.ro` instances) and **multi-monomorphization alloc/indexmap helpers** (`dying_next`, `BTreeMap::drop`, `IndexMapCore::get_index_of`) remain honestly masked (`564` residual relocations).
- Unmatched `action-dispatch` FDEs (`action_tag_selector`, `admission_check_2`, 10 missing router handlers, 3 router callers, 4 `extent-mismatch` entries), remaining relocation placements, data/vtable/unwind integration, and full `action-dispatch` `identity` remain open.

## Controls & offline verification

- **685/685** `+8`-byte displacement shifts (one per placed slot) fail `byte_progress.compare`.
- **85/85** single-bit target corruptions fail `byte_progress.compare`.
- **85/85** zero-fill placement reversals recover the exact archived unplaced compiler body SHA-256.
- Deterministic double clean-room rebuild verified with `rustc 1.95.0 (59807616e 2026-04-14)`. See [offline.log](offline.log).

```bash
(cd research/work-items/RE-010-i3924-action-dispatch-got-peer-placements && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 tools/verify_packets.py research/work-items/RE-010-i3924-action-dispatch-got-peer-placements
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v tests/test_action_dispatch_i3924_got_peer_placements_115.py
```
