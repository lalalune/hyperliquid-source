# RE-001 (#3922 / #3918 / #3924) · Node #115 `evm-rpc` Signed EIP-2930 Transaction JSON Map Serializer (`0x298a150..0x298a369`, 537 B)

- **Issue:** Part of #3922 (`evm-rpc`; cross-referenced with #3918 `evm` and #3924 `action-dispatch`).
- **Target:** Linux x86-64 `artifacts/node/115/hl-node`, 105,896,032 bytes, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- **Coordinates:** Linked ELF virtual addresses (VAs), half-open `[start, end)`.
- **Build / Tools:** `rustc 1.95.0 (59807616e 2026-04-14)`, `cargo +1.95.0 rustc --release --offline --locked -- -Csave-temps` with `opt-level = 3`, `lto = "thin"`, `codegen-units = 16`, `#![forbid(unsafe_code)]`, zero external crates, plain UTF-8 hex (`body.hex`, zero binary files), Python 3.12 stdlib verifier.
- **Claim Status:** Observation for all ELF `.eh_frame` FDE extents (`FDE index 33905`, `FDE VA 0xd72cc0`, `CIE 0xca6ed8`, `LSDA = None`), `.text` bytes, single direct `E8` caller `0x22da4e5` (`+0x745` inside FDE `17216`, `0x22d9da0..0x22da78f`, `2,543 B`, after tagging `"type": "0x1"`), all 20 external RIP-relative relocation witnesses (9 `.rodata` JSON keys `"chainId"` `0x6018cd`, `"nonce"` `0x6018d4`, `"gasPrice"` `0x459ac8`, `"gas"` `0x6018d9`, `"to"` `0x6018dc`, `"value"` `0x6018de`, `"accessList"` `0x601908`, `"input"` `0x6018e3`, `"hash"` `0x459eb4` + 11 direct `E8` calls across 9 registered Eth RPC JSON serializers `0x260fbd0`, `0x250e2a0` ×3, `0x250e8f0`, `0x250ebe0`, `0x25b3530`, `0x262d7e0`, `0x25a2fc0`, `0x22de4b0`, `0x2595d80`), and compiled object comparison. Clean-room crate, type, field, and function names (`evm_eip2930_tx_ser`, `MapSer`, `FlatMapSer`, `QtyU64`, `QtyU128`, `U256`, `Signature`, `RpcSignature`, `TxEip2930`, `SignedEip2930`, `serialize_eip2930_tx`) are descriptive placeholders grounded in observed layouts, constants, and call edges, not recovered private identifiers.
  **Comparison status:** exact **`537 / 537 B`** extent, **`457 / 537 B` (`85.10%`)** raw-equal, **`457 / 457 B` (`100.00%`)** non-relocation bytes equal (`relocation_qualified = true`, `non_relocation_difference_offsets = []`) across all twenty 4-byte relocation slots (`80` relocation bytes). **No window is registered in `research/byte-windows.json` (or `research/byte-windows/*.json`) and no existing or pinned file is modified.**

## Bounded Question

What are the exact binary semantics, caller provenance, `.rodata` / direct-call witnesses, and clean-room `rustc 1.95.0` machine-code match for the uncovered node #115 FDE `0x298a150..0x298a369` (`537 B`, FDE index `33905`, FDE VA `0xd72cc0`, `CIE 0xca6ed8`, `LSDA = None`), which serializes a signed EIP-2930 (`"type": "0x1"`) Ethereum transaction envelope, its flattened ECDSA signature, and its 32-byte transaction `hash` into an RPC JSON map?

## Observations

1. **Direct Caller Provenance Verified:** Binary-wide scan of `.text` and `.rela.dyn` confirms **0** `E9` tail callers, **0** `.rela.dyn` references, and exactly **1** direct `E8` call site: `0x22da4e5` (`+0x745` inside FDE `17216`, `0x22d9da0..0x22da78f`, `2,543 B`), which populates the tag key `"type"` (`.rodata 0x45a144`, len `4`) and value `"0x1"` (`.rodata 0x5eaa2d`, len `3`) immediately before calling `0x298a150`.
2. **Map Start & `Cow<TxEip2930>` `Vec`-Capacity Niche Deref (`+0x00..+0x32`):** Calls `0x260fbd0` (`node115-harness-units-b-260fbd0`) with `(ser, None)` and returns early when `cl & 1 != 0`, storing the map handle at `[rsp+0x8]`. Dereferences `Cow<'_, TxEip2930>` at `rbx` by testing `[rbx+0x68] == isize::MIN` (`xor eax, eax; cmp rax, [rbx+0x68]; mov r14, rbx; jno +3; mov r14, [rbx]`) via Rust's `Vec` capacity high-bit niche on `access_list`.
3. **8-Field EIP-2930 Payload, Flattened `Cow<Signature>`, and `hash` Emission (`+0x32..+0x218`):**
   - Emits `"chainId"` (`+0x50`), `"nonce"` (`+0x58`), and `"gas"` (`+0x60`) via `0x250e2a0`; `"gasPrice"` (`+0x40`) via `0x250e8f0`; `"to"` (`+0x80`) via `0x250ebe0`; `"value"` (`+0x00`) via `0x25b3530`; `"accessList"` (`+0x68`) via `0x262d7e0`; and `"input"` (`+0x20`) via `0x25a2fc0`, propagating any non-null error.
   - Dereferences `Cow<'_, Signature>` at `rbx+0xc8` via `BYTE PTR [rbx+0x108] == 2`, materializes `RpcSignature { y_parity: Some(parity), v: Some(parity), r, s }` (`0x60 B`) at `[rsp+0x18..+0x78]`, calls `0x22de4b0` (`node115-harness-rematch-06-22de4b0`), and finally emits `"hash"` (`.rodata 0x459eb4`, `&rbx+0xa0`) via `0x2595d80` (`node115-i3922-server-macro-2595d80`), returning with `LSDA = None`.
4. **20/20 External Relocation Witnesses Verified (`80` relocation bytes total):**
   - `+0x00f` (reloc `+0x010`, `R_X86_64_PLT32`): `0x260fbd0` (`node115-harness-units-b-260fbd0`).
   - `+0x045`/`+0x05b` (relocs `+0x048`, `+0x05c`): `.rodata 0x6018cd` (`"chainId"`) -> `0x250e2a0`.
   - `+0x076`/`+0x08c` (relocs `+0x079`, `+0x08d`): `.rodata 0x6018d4` (`"nonce"`) -> `0x250e2a0`.
   - `+0x09f`/`+0x0b5` (relocs `+0x0a2`, `+0x0b6`): `.rodata 0x459ac8` (`"gasPrice"`) -> `0x250e8f0`.
   - `+0x0c8`/`+0x0de` (relocs `+0x0cb`, `+0x0df`): `.rodata 0x6018d9` (`"gas"`) -> `0x250e2a0`.
   - `+0x0f3`/`+0x104` (relocs `+0x0f6`, `+0x105`): `.rodata 0x6018dc` (`"to"`) -> `0x250ebe0`.
   - `+0x117`/`+0x126` (relocs `+0x11a`, `+0x127`): `.rodata 0x6018de` (`"value"`) -> `0x25b3530`.
   - `+0x13d`/`+0x149` (relocs `+0x140`, `+0x14a`): `.rodata 0x601908` (`"accessList"`) -> `0x262d7e0`.
   - `+0x160`/`+0x16f` (relocs `+0x163`, `+0x170`): `.rodata 0x6018e3` (`"input"`) -> `0x25a2fc0`.
   - `+0x1e3` (reloc `+0x1e4`, `R_X86_64_PLT32`): `0x22de4b0` (`node115-harness-rematch-06-22de4b0`).
   - `+0x1fd`/`+0x20c` (relocs `+0x200`, `+0x20d`): `.rodata 0x459eb4` (`"hash"`) -> `0x2595d80`.

## Clean-Room Reconstruction & Honest Scope

- `harness/src/main.rs` (`#![forbid(unsafe_code)]`, zero external crates, default `opt-level = 3, lto = "thin", codegen-units = 16` with no special LLVM flags) reconstructs `serialize_eip2930_tx(&SignedEip2930<'_>, usize) -> SerResult`.
- `tools/byte_progress.py::compare` confirms `537 / 537 B` exact extent, `457 / 537` raw-equal (`85.10%`), `457 / 457` non-relocation bytes equal (`100.00%`), `non_relocation_difference_offsets = []`, and `relocation_qualified = true`.
- Limits: caller FDE `0x22d9da0` and the nine registered callee serializers remain outside this packet; no captured binary is executed; compiled bytes are stored as plain UTF-8 hex (`body.hex`); and neither `research/byte-windows.json` nor `research/byte-windows/*.json` is edited.

## Evidence

Change types: non-ui

Test results: Linux x86-64, Python 3.12.3, `rustc 1.95.0 (59807616e 2026-04-14)`. Commands below pass offline; raw output is captured in `offline.log`.

Proof of change: Adds the first static binary witness and `457/457` non-relocation byte match for uncovered node #115 FDE `0x298a150..0x298a369` (`537 B`), verified by 5 Rust unit tests, 4 Python unittest cases, and 7/7 single-byte tamper controls with zero edits to existing or pinned files.

Runtime logs: See [offline.log](offline.log) and [evidence.json](evidence.json). No captured binary was executed.

```sh
P=research/work-items/RE-001-i3922-evm-rpc-eip2930-tx-ser-298a150
cargo +1.95.0 test --offline --locked --manifest-path "$P/harness/Cargo.toml"
python3 -B "$P/verify.py" --check --controls --rebuild
python3 -B tools/run_tests.py tests --only tests/test_evm_rpc_eip2930_tx_ser_298a150_115.py
(cd "$P" && sha256sum -c MANIFEST.sha256)
```
