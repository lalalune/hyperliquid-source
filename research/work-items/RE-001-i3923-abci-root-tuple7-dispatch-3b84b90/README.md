# RE-001 (#3923 / #3914) · Node #115 `abci` 7-Field Root-Group Tuple Vtable Dispatch (`0x3b84b90..0x3b84ce5`, 341 B)

- **Issue:** Part of #3923 (`abci`; cross-referenced with #3914 `l1-shared`).
- **Target:** Linux x86-64 `artifacts/node/115/hl-node`, 105,896,032 bytes, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- **Coordinates:** Linked ELF virtual addresses (VAs), half-open `[start, end)`.
- **Build / Tools:** `rustc 1.95.0 (59807616e 2026-04-14)`, `cargo +1.95.0 rustc --release --offline --locked -- -Csave-temps` with `opt-level = 3`, `lto = "thin"`, `codegen-units = 16`, `#![forbid(unsafe_code)]`, zero external crates, plain UTF-8 hex (`body.hex`, zero binary files), Python 3.12 stdlib verifier.
- **Claim Status:** Observation for all ELF `.eh_frame` FDE extents (`FDE index 64297`, `FDE VA 0xe3ec78`, `CIE 0xca6ed8`, `LSDA = None`), `.text` bytes, `.rela.dyn` vtable slot `0x648cce0 -> 0x3b84b90` inside `.data.rel.ro` vtable `0x648ccc8` (referenced by `.text` LEA `0x44e781e` in FDE `82159`, `0x44e7700..0x44e78db`), all 6 external RIP-relative relocation witnesses (5 `.data.rel.ro` field vtables `0x6488430`, `0x648cbb0`, `0x6488548`, `0x648cbd8`, `0x648cc00` + 1 direct `E8` call to registered ABCI root-group helper `0x41ae3e0`), and compiled object comparison. Clean-room crate, trait, type, field, and function names (`abci_tuple7_hash`, `RootNode`, `FieldA`..`FieldE`, `Record`, `visit_tuple7`, `dispatch_record`) are descriptive placeholders grounded in observed field offsets, vtable `(size, align)` headers, and call edges, not recovered private identifiers.
  **Comparison status:** exact **`341 / 341 B`** extent, **`318 / 341 B` (`93.26%`)** raw-equal, **`317 / 317 B` (`100.00%`)** non-relocation bytes equal (`relocation_qualified = true`, `non_relocation_difference_offsets = []`) across all six 4-byte relocation slots (`+0x15`, `+0x38`, `+0x50`, `+0x76`, `+0x8b`, `+0x149`). **No window is registered in `research/byte-windows.json` (or `research/byte-windows/*.json`) and no existing or pinned file is modified.**

## Bounded Question

What are the exact binary semantics, `.data.rel.ro` vtable provenance, field layout witnesses, and clean-room `rustc 1.95.0` machine-code match for the uncovered node #115 FDE `0x3b84b90..0x3b84ce5` (`341 B`, FDE index `64297`, FDE VA `0xe3ec78`, `CIE 0xca6ed8`, `LSDA = None`), sitting directly after registered `node115-alt-seq-tuples-w2-3b84b80` and dispatching 7 typed record fields to registered `0x41ae3e0` (`node115-fp-elf-root-group-41ae3e0`)?

## Observations

1. **Vtable Provenance Verified:** `.rela.dyn` stores one `R_X86_64_RELATIVE` entry mapping `0x648cce0 -> 0x3b84b90` (method slot `+0x18` of `.data.rel.ro` vtable `0x648ccc8` with `size = 8, align = 8`). Binary-wide scan of `.text` confirms **0** direct `E8`/`E9` callers and **1** `.text` LEA referencing vtable `0x648ccc8`: `0x44e781e` (`+0x11e` inside FDE `82159`, `0x44e7700..0x44e78db`, `475 B`).
2. **Branchless 7-Field Fat-Pointer & Singleton-Slice Packing (`+0x00..+0x154`):** Allocates `0xe8` bytes on the stack, dereferences `self: &&Record` (`rcx = [rdi]`), constructs 7 `&dyn RootNode` fat pointers at `[rsp+0x08..+0x78]` for offsets `+0x00`, `+0x18`, `+0x70`, `+0x84`, `+0x99`, `+0x30`, `+0x50` using 5 concrete vtables, builds 7 length-1 slice headers `[&[&dyn RootNode]; 7]` at `[rsp+0x78..+0xe8]`, and calls `0x41ae3e0` (`node115-fp-elf-root-group-41ae3e0`, `1,135 B`) with `(state, &tuple7)`, returning with `LSDA = None`.
3. **6/6 External Relocation Witnesses Verified (`24` relocation bytes total):**
   - `+0x012` (reloc `+0x015..+0x019`, `R_X86_64_PC32`, width `4`): `.data.rel.ro 0x6488430` (`size=24, align=8`, fields `+0x00` & `+0x18`).
   - `+0x035` (reloc `+0x038..+0x03c`, `R_X86_64_PC32`, width `4`): `.data.rel.ro 0x648cbb0` (`size=20, align=1`, field `+0x70`).
   - `+0x04d` (reloc `+0x050..+0x054`, `R_X86_64_PC32`, width `4`): `.data.rel.ro 0x6488548` (`size=21, align=1`, fields `+0x84` & `+0x99`).
   - `+0x073` (reloc `+0x076..+0x07a`, `R_X86_64_PC32`, width `4`): `.data.rel.ro 0x648cbd8` (`size=32, align=8`, field `+0x30`).
   - `+0x088` (reloc `+0x08b..+0x08f`, `R_X86_64_PC32`, width `4`): `.data.rel.ro 0x648cc00` (`size=32, align=8`, field `+0x50`).
   - `+0x148` (reloc `+0x149..+0x14d`, `R_X86_64_PLT32`, width `4`): `0x41ae3e0` (`node115-fp-elf-root-group-41ae3e0`, FDE `73998`, `1,135 B`).

## Clean-Room Reconstruction & Honest Scope

- `harness/src/main.rs` (`#![forbid(unsafe_code)]`, zero external crates, default `opt-level = 3, lto = "thin", codegen-units = 16` with no special LLVM flags) reconstructs `dispatch_record(&&Record, &mut usize) -> u8`.
- `tools/byte_progress.py::compare` confirms `341 / 341 B` exact extent, `318 / 341` raw-equal (`93.26%`), `317 / 317` non-relocation bytes equal (`100.00%`), `non_relocation_difference_offsets = []`, and `relocation_qualified = true`.
- Limits: vtable-consumer FDE `0x44e7700` and callee FDE `0x41ae3e0` remain outside this packet; no captured binary is executed; compiled bytes are stored as plain UTF-8 hex (`body.hex`); and neither `research/byte-windows.json` nor `research/byte-windows/*.json` is edited.

## Evidence

Change types: non-ui

Test results: Linux x86-64, Python 3.12.3, `rustc 1.95.0 (59807616e 2026-04-14)`. Commands below pass offline; raw output is captured in `offline.log`.

Proof of change: Adds the first static binary witness and `317/317` non-relocation byte match for uncovered node #115 FDE `0x3b84b90..0x3b84ce5` (`341 B`), verified by 5 Rust unit tests, 4 Python unittest cases, and 7/7 single-byte tamper controls with zero edits to existing or pinned files.

Runtime logs: See [offline.log](offline.log) and [evidence.json](evidence.json). No captured binary was executed.

```sh
P=research/work-items/RE-001-i3923-abci-root-tuple7-dispatch-3b84b90
cargo +1.95.0 test --offline --locked --manifest-path "$P/harness/Cargo.toml"
python3 -B "$P/verify.py" --check --controls --rebuild
python3 -B tools/run_tests.py tests --only tests/test_abci_root_tuple7_dispatch_3b84b90_115.py
(cd "$P" && sha256sum -c MANIFEST.sha256)
```
