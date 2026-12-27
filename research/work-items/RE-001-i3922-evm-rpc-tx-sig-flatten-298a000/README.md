# RE-001 (#3922 / #3918 / #3924) · Node #115 `evm-rpc` Signed Transaction Signature & Hash Map Serializer (`0x298a000..0x298a142`, 322 B)

- **Issue:** Part of #3922 (`evm-rpc`; cross-referenced with #3918 `evm` and #3924 `action-dispatch`).
- **Target:** Linux x86-64 `artifacts/node/115/hl-node`, 105,896,032 bytes, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- **Coordinates:** Linked ELF virtual addresses (VAs), half-open `[start, end)`.
- **Build / Tools:** `rustc 1.95.0 (59807616e 2026-04-14)`, `cargo +1.95.0 rustc --release --offline --locked -- -Csave-temps` with `opt-level = 3`, `lto = "thin"`, `codegen-units = 16`, `#![forbid(unsafe_code)]`, zero external crates, plain UTF-8 hex (`body.hex`, zero binary files), Python 3.12 stdlib verifier.
- **Claim Status:** Observation for all ELF `.eh_frame` FDE extents (`FDE index 33904`, `FDE VA 0xd72c88`, `CIE 0xca6ed8`, `LSDA = None`), `.text` bytes, single direct `E8` caller `0x22d9f92` (`+0x1f2` inside FDE `17216`, `0x22d9da0..0x22da78f`, `2,543 B`), all 11 external RIP-relative relocation witnesses (5 `.rodata` JSON keys `"r"` `0x5ea95f`, `"s"` `0x5ea960`, `"yParity"` `0x5ea958`, `"v"` `0x5eabb3`, `"hash"` `0x459eb4` + 6 direct `E8` calls into registered Eth RPC JSON serializers `0x2961fa0`, `0x25b3530` ×2, `0x250efb0` ×2, `0x2595d80`), and compiled object comparison. Crate, type, field, and function names (`evm_tx_sig_ser`, `MapSer`, `FlatMapSer`, `U256`, `Signature`, `RpcSignature`, `SignedTxEnvelope`, `serialize_signed_tx`) are descriptive placeholders grounded in observed layouts, constants, and call edges, not recovered private identifiers.
  **Comparison status:** exact **`322 / 322 B`** extent, **`278 / 322 B` (`86.34%`)** raw-equal, **`278 / 278 B` (`100.00%`)** non-relocation bytes equal (`relocation_qualified = true`, `non_relocation_difference_offsets = []`) across all eleven 4-byte relocation slots (`+0x18`, `+0x97`, `+0xa1`, `+0xbb`, `+0xc5`, `+0xd5`, `+0xe9`, `+0xfe`, `+0x10d`, `+0x129`, `+0x136`). **No window is registered in `research/byte-windows.json` (or `research/byte-windows/*.json`) and no existing or pinned file is modified.**

## Bounded Question

What are the exact binary semantics, caller provenance, `.rodata` / direct-call witnesses, and `rustc 1.95.0` machine-code match for the uncovered node #115 FDE `0x298a000..0x298a142` (`322 B`, FDE index `33904`, FDE VA `0xd72c88`, `CIE 0xca6ed8`, `LSDA = None`), which flattens an Ethereum transaction envelope's inner fields, ECDSA signature (`r`, `s`, `yParity`, `v`), and 32-byte transaction `hash` into an RPC JSON map?

## Observations

1. **Direct Caller Provenance Verified:** Binary-wide scan of `.text` and `.rela.dyn` confirms **0** `E9` tail callers, **0** `.rela.dyn` pointers, and exactly **1** direct `E8` call site: `0x22d9f92` (`+0x1f2` inside FDE `17216`, `0x22d9da0..0x22da78f`, `2,543 B`), which populates `[rsp+0x1f8]` (`+0xb8`) and sets `[rsp+0x238] = 0x2` (`+0xf8`, `Cow::Borrowed` niche tag) immediately before calling `0x298a000`.
2. **Inner Transaction Serialization & `Cow<Signature>` Niche Deref (`+0x00..+0x8e`):** Stores map serializer `rsi` at `[rsp+0x8]`, passes `&mut ser` (`r14`) to `0x2961fa0` (`node115-p12-legacy-tx-json-2961fa0`, `314 B`), and returns early on non-null error (`test rax, rax`). Inspects `BYTE PTR [rbx+0xf8] == 2` (Rust's `bool` niche discriminant for `Cow<'_, Signature>` at `[rbx+0xb8..+0x100]`): loads `&Signature` from `[rbx+0xb8]` when `== 2`, otherwise takes inline `&[rbx+0xb8]`. Copies `s` (`+0x20..+0x40`) to `[rsp+0x58..+0x78]`, `r` (`+0x00..+0x20`) to `[rsp+0x38..+0x58]`, and zero-extends `odd_y_parity` (`+0x40`) into `Some(parity)` at `[rsp+0x18..+0x28]` (`yParity`) and `[rsp+0x28..+0x38]` (`v`), storing `FlatMapSer(&mut ser)` at `[rsp+0x10]`.
3. **5-Field JSON Map Emission (`+0x8f..+0x141`):** Emits `"r"` (len `1`, `.rodata 0x5ea95f`) and `"s"` (len `1`, `.rodata 0x5ea960`) via `0x25b3530` (`node115-i3924-eth-rpc-json-25b3530`, `335 B`); `"yParity"` (len `7`, `.rodata 0x5ea958`) and `"v"` (len `1`, `.rodata 0x5eabb3`) via `0x250efb0` (`node115-i3924-eth-rpc-json-250efb0`, `365 B`); and finally `"hash"` (len `4`, `.rodata 0x459eb4`, `&self+0x90`) via `0x2595d80` (`node115-i3922-server-macro-2595d80`, `191 B`), propagating every non-null error and returning with `LSDA = None`.
4. **11/11 External Relocation Witnesses Verified (`44` relocation bytes total):**
   - `+0x017` (reloc `+0x018..+0x01c`, `R_X86_64_PLT32`, width `4`): `0x2961fa0` (`node115-p12-legacy-tx-json-2961fa0`).
   - `+0x094` (reloc `+0x097..+0x09b`, `R_X86_64_PC32`, width `4`): `.rodata` `0x5ea95f` (`"r"`).
   - `+0x0a0` (reloc `+0x0a1..+0x0a5`, `R_X86_64_PLT32`, width `4`): `0x25b3530` (`node115-i3924-eth-rpc-json-25b3530`, `"r"`).
   - `+0x0b8` (reloc `+0x0bb..+0x0bf`, `R_X86_64_PC32`, width `4`): `.rodata` `0x5ea960` (`"s"`).
   - `+0x0c4` (reloc `+0x0c5..+0x0c9`, `R_X86_64_PLT32`, width `4`): `0x25b3530` (`node115-i3924-eth-rpc-json-25b3530`, `"s"`).
   - `+0x0d2` (reloc `+0x0d5..+0x0d9`, `R_X86_64_PC32`, width `4`): `.rodata` `0x5ea958` (`"yParity"`).
   - `+0x0e8` (reloc `+0x0e9..+0x0ed`, `R_X86_64_PLT32`, width `4`): `0x250efb0` (`node115-i3924-eth-rpc-json-250efb0`, `"yParity"`).
   - `+0x0fb` (reloc `+0x0fe..+0x102`, `R_X86_64_PC32`, width `4`): `.rodata` `0x5eabb3` (`"v"`).
   - `+0x10c` (reloc `+0x10d..+0x111`, `R_X86_64_PLT32`, width `4`): `0x250efb0` (`node115-i3924-eth-rpc-json-250efb0`, `"v"`).
   - `+0x126` (reloc `+0x129..+0x12d`, `R_X86_64_PC32`, width `4`): `.rodata` `0x459eb4` (`"hash"`).
   - `+0x135` (reloc `+0x136..+0x13a`, `R_X86_64_PLT32`, width `4`): `0x2595d80` (`node115-i3922-server-macro-2595d80`, `"hash"`).

## Origin and Build Options

- Earlier versions of this packet called the harness clean-room. Nothing in the packet supports that, and the word is withdrawn. How the harness text was written is not recorded.
- The function is an instance of published serde code. The keys `r`, `s`, `yParity` and `v`, their order and the parity written to both of the last two are those of `HumanReadableRepr` and
  `impl Serialize for Signature` in alloy-primitives (`src/signature/sig.rs`, read in 1.5.2); transaction, signature and `hash` in this order are the serde form of `Signed` in alloy-consensus
  (`src/signed.rs`, read in 2.1.1). Both are MIT OR Apache-2.0. The harness does not use these crates, and its four callees are stand-ins.
- `harness/Cargo.toml` does not set `overflow-checks`, so the body was compiled without them. Whether they change the bytes is not tested.
- The header comment of `harness/src/main.rs` was changed on 2026-12-26 and its digest in `evidence.json` with it. No code line changed; the harness has not been built again since.

## Reconstruction & Scope

- `harness/src/main.rs` (`#![forbid(unsafe_code)]`, zero external crates, default `opt-level = 3, lto = "thin", codegen-units = 16` with no special LLVM flags) reconstructs `serialize_signed_tx(&SignedTxEnvelope<'_>, MapSer) -> SerResult`.
- `tools/byte_progress.py::compare` confirms `322 / 322 B` exact extent, `278 / 322` raw-equal (`86.34%`), `278 / 278` non-relocation bytes equal (`100.00%`), `non_relocation_difference_offsets = []`, and `relocation_qualified = true`.
- Limits: caller FDE `0x22d9da0` and the four registered callee serializers remain outside this packet; no captured binary is executed; compiled bytes are stored as plain UTF-8 hex (`body.hex`); and neither `research/byte-windows.json` nor `research/byte-windows/*.json` is edited.

## Evidence

Change types: non-ui

Test results: Linux x86-64, Python 3.12.3, `rustc 1.95.0 (59807616e 2026-04-14)`. Commands below pass offline; raw output is captured in `offline.log`.

Proof of change: Adds the first static binary witness and `278/278` non-relocation byte match for uncovered node #115 FDE `0x298a000..0x298a142` (`322 B`), verified by 5 Rust unit tests, 4 Python unittest cases, and 7/7 single-byte tamper controls with zero edits to existing or pinned files.

Runtime logs: See [offline.log](offline.log) and [evidence.json](evidence.json). No captured binary was executed.

```sh
P=research/work-items/RE-001-i3922-evm-rpc-tx-sig-flatten-298a000
cargo +1.95.0 test --offline --locked --manifest-path "$P/harness/Cargo.toml"
python3 -B "$P/verify.py" --check --controls --rebuild
python3 -B tools/run_tests.py tests --only tests/test_evm_rpc_tx_sig_flatten_298a000_115.py
(cd "$P" && sha256sum -c MANIFEST.sha256)
```
