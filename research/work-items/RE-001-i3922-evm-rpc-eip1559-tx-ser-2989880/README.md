# RE-001 (#3922 / #3918 / #3924) · Node #115 `evm-rpc` Signed EIP-1559 Transaction JSON Map Serializer (`0x2989880..0x2989ac6`, 582 B)

- **Issue:** Part of #3922 (`evm-rpc`; cross-referenced with #3918 `evm` and #3924 `action-dispatch`).
- **Target:** Linux x86-64 `artifacts/node/115/hl-node`, 105,896,032 bytes, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- **Coordinates:** Linked ELF virtual addresses (VAs), half-open `[start, end)`.
- **Build / Tools:** `rustc 1.95.0 (59807616e 2026-04-14)`, `cargo +1.95.0 rustc --release --offline --locked -- -Csave-temps` with `opt-level = 3`, `lto = "thin"`, `codegen-units = 16`, `#![forbid(unsafe_code)]`, zero external crates, plain UTF-8 hex (`body.hex`, zero binary files), Python 3.12 stdlib verifier.
- **Claim Status:** Observation for all ELF `.eh_frame` FDE extents (`FDE index 33902`, `FDE VA 0xd72c18`, `CIE 0xca6ed8`, `LSDA = None`), `.text` bytes, single direct `E8` caller `0x22da2a3` (`+0x503` inside FDE `17216`, `0x22d9da0..0x22da78f`, `2,543 B`, after tagging `"type": "0x2"`), all 22 external RIP-relative relocation witnesses (10 `.rodata` JSON keys `"chainId"` `0x6018cd`, `"nonce"` `0x6018d4`, `"gas"` `0x6018d9`, `"maxFeePerGas"` `0x6018e8`, `"maxPriorityFeePerGas"` `0x6018f4`, `"to"` `0x6018dc`, `"value"` `0x6018de`, `"accessList"` `0x601908`, `"input"` `0x6018e3`, `"hash"` `0x459eb4` + 12 direct `E8` calls across 9 registered Eth RPC JSON serializers `0x260fbd0`, `0x250e2a0` ×3, `0x250e8f0` ×2, `0x250ebe0`, `0x25b3530`, `0x262d7e0`, `0x25a2fc0`, `0x22de4b0`, `0x2595d80`), and compiled object comparison. Clean-room crate, type, field, and function names (`evm_eip1559_tx_ser`, `MapSer`, `FlatMapSer`, `QtyU64`, `QtyU128`, `U256`, `Signature`, `RpcSignature`, `TxEip1559`, `SignedEip1559`, `serialize_eip1559_tx`) are descriptive placeholders grounded in observed layouts, constants, and call edges, not recovered private identifiers.
  **Comparison status:** exact **`582 / 582 B`** extent, **`494 / 582 B` (`84.88%`)** raw-equal, **`494 / 494 B` (`100.00%`)** non-relocation bytes equal (`relocation_qualified = true`, `non_relocation_difference_offsets = []`) across all twenty-two 4-byte relocation slots (`88` relocation bytes). **No window is registered in `research/byte-windows.json` (or `research/byte-windows/*.json`) and no existing or pinned file is modified.**

## Bounded Question

What are the exact binary semantics, caller provenance, `.rodata` / direct-call witnesses, and clean-room `rustc 1.95.0` machine-code match for the uncovered node #115 FDE `0x2989880..0x2989ac6` (`582 B`, FDE index `33902`, FDE VA `0xd72c18`, `CIE 0xca6ed8`, `LSDA = None`), which serializes a signed EIP-1559 (`"type": "0x2"`) Ethereum transaction envelope, its flattened ECDSA signature, and its 32-byte transaction `hash` into an RPC JSON map?

## Observations

1. **Direct Caller Provenance Verified:** Binary-wide scan of `.text` and `.rela.dyn` confirms **0** `E9` tail callers, **0** `.rela.dyn` references, and exactly **1** direct `E8` call site: `0x22da2a3` (`+0x503` inside FDE `17216`, `0x22d9da0..0x22da78f`, `2,543 B`), which populates the tag key `"type"` (`.rodata 0x45a144`, len `4`) and value `"0x2"` (`.rodata 0x5eaa37`, len `3`) immediately before calling `0x2989880`.
2. **Map Start & `Cow<TxEip1559>` `Vec`-Capacity Niche Deref (`+0x00..+0x32`):** Calls `0x260fbd0` (`node115-harness-units-b-260fbd0`) with `(ser, None)` and returns early when `cl & 1 != 0`, storing the map handle at `[rsp+0x8]`. Dereferences `Cow<'_, TxEip1559>` at `rbx` by testing `[rbx+0x78] == isize::MIN` (`xor eax, eax; cmp rax, [rbx+0x78]; mov r14, rbx; jno +3; mov r14, [rbx]`) via Rust's `Vec` capacity high-bit niche on `access_list`.
3. **9-Field EIP-1559 Payload, Flattened `Cow<Signature>`, and `hash` Emission (`+0x32..+0x245`):**
   - Emits `"chainId"` (`+0x60`), `"nonce"` (`+0x68`), and `"gas"` (`+0x70`) via `0x250e2a0`; `"maxFeePerGas"` (`+0x40`) and `"maxPriorityFeePerGas"` (`+0x50`) via `0x250e8f0`; `"to"` (`+0x90`) via `0x250ebe0`; `"value"` (`+0x00`) via `0x25b3530`; `"accessList"` (`+0x78`) via `0x262d7e0`; and `"input"` (`+0x20`) via `0x25a2fc0`, propagating any non-null error.
   - Dereferences `Cow<'_, Signature>` at `rbx+0xd8` via `BYTE PTR [rbx+0x118] == 2`, materializes `RpcSignature { y_parity: Some(parity), v: Some(parity), r, s }` (`0x60 B`) at `[rsp+0x18..+0x78]`, calls `0x22de4b0` (`node115-harness-rematch-06-22de4b0`), and finally emits `"hash"` (`.rodata 0x459eb4`, `&rbx+0xb0`) via `0x2595d80` (`node115-i3922-server-macro-2595d80`), returning with `LSDA = None`.
4. **22/22 External Relocation Witnesses Verified (`88` relocation bytes total):**
   - `+0x00f` (reloc `+0x010`, `R_X86_64_PLT32`): `0x260fbd0` (`node115-harness-units-b-260fbd0`).
   - `+0x045`/`+0x05b` (relocs `+0x048`, `+0x05c`): `.rodata 0x6018cd` (`"chainId"`) -> `0x250e2a0`.
   - `+0x076`/`+0x08c` (relocs `+0x079`, `+0x08d`): `.rodata 0x6018d4` (`"nonce"`) -> `0x250e2a0`.
   - `+0x09f`/`+0x0b5` (relocs `+0x0a2`, `+0x0b6`): `.rodata 0x6018d9` (`"gas"`) -> `0x250e2a0`.
   - `+0x0c8`/`+0x0de` (relocs `+0x0cb`, `+0x0df`): `.rodata 0x6018e8` (`"maxFeePerGas"`) -> `0x250e8f0`.
   - `+0x0f5`/`+0x10b` (relocs `+0x0f8`, `+0x10c`): `.rodata 0x6018f4` (`"maxPriorityFeePerGas"`) -> `0x250e8f0`.
   - `+0x120`/`+0x131` (relocs `+0x123`, `+0x132`): `.rodata 0x6018dc` (`"to"`) -> `0x250ebe0`.
   - `+0x144`/`+0x153` (relocs `+0x147`, `+0x154`): `.rodata 0x6018de` (`"value"`) -> `0x25b3530`.
   - `+0x16a`/`+0x176` (relocs `+0x16d`, `+0x177`): `.rodata 0x601908` (`"accessList"`) -> `0x262d7e0`.
   - `+0x18d`/`+0x19c` (relocs `+0x190`, `+0x19d`): `.rodata 0x6018e3` (`"input"`) -> `0x25a2fc0`.
   - `+0x210` (reloc `+0x211`, `R_X86_64_PLT32`): `0x22de4b0` (`node115-harness-rematch-06-22de4b0`).
   - `+0x22a`/`+0x239` (relocs `+0x22d`, `+0x23a`): `.rodata 0x459eb4` (`"hash"`) -> `0x2595d80`.

## Clean-Room Reconstruction & Honest Scope

- `harness/src/main.rs` (`#![forbid(unsafe_code)]`, zero external crates, default `opt-level = 3, lto = "thin", codegen-units = 16` with no special LLVM flags) reconstructs `serialize_eip1559_tx(&SignedEip1559<'_>, usize) -> SerResult`.
- `tools/byte_progress.py::compare` confirms `582 / 582 B` exact extent, `494 / 582` raw-equal (`84.88%`), `494 / 494` non-relocation bytes equal (`100.00%`), `non_relocation_difference_offsets = []`, and `relocation_qualified = true`.
- Limits: caller FDE `0x22d9da0` and the nine registered callee serializers remain outside this packet; no captured binary is executed; compiled bytes are stored as plain UTF-8 hex (`body.hex`); and neither `research/byte-windows.json` nor `research/byte-windows/*.json` is edited.

## Evidence

Change types: non-ui

Test results: Linux x86-64, Python 3.12.3, `rustc 1.95.0 (59807616e 2026-04-14)`. Commands below pass offline; raw output is captured in `offline.log`.

Proof of change: Adds the first static binary witness and `494/494` non-relocation byte match for uncovered node #115 FDE `0x2989880..0x2989ac6` (`582 B`), verified by 5 Rust unit tests, 4 Python unittest cases, and 7/7 single-byte tamper controls with zero edits to existing or pinned files.

Runtime logs: See [offline.log](offline.log) and [evidence.json](evidence.json). No captured binary was executed.

```sh
P=research/work-items/RE-001-i3922-evm-rpc-eip1559-tx-ser-2989880
cargo +1.95.0 test --offline --locked --manifest-path "$P/harness/Cargo.toml"
python3 -B "$P/verify.py" --check --controls --rebuild
python3 -B tools/run_tests.py tests --only tests/test_evm_rpc_eip1559_tx_ser_2989880_115.py
(cd "$P" && sha256sum -c MANIFEST.sha256)
```
