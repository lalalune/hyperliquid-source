# RE-015 (#3929 / #11361) · Node #115 `spotMeta` `[u64; 2]` JSON Token-Pair Serializer (`0x2f01d50..0x2f01e1d`, 205 B)

- **Issue:** Part of #3929 (acceptance audit, `info-api`; cross-referenced with #11361 synchronized-state APIs and #3908 `assets` spot metadata).
- **Target:** Linux x86-64 `artifacts/node/115/hl-node`, 105,896,032 bytes, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- **Coordinates:** Linked ELF virtual addresses (VAs), half-open `[start, end)`.
- **Build / Tools:** `rustc 1.95.0 (59807616e 2026-04-14)`, `cargo +1.95.0 rustc --release --offline --locked -- -Csave-temps` with `opt-level = 3`, `lto = "thin"`, `codegen-units = 16`, `#![forbid(unsafe_code)]`, zero external crates, plain UTF-8 hex (`body.hex`, zero binary files), Python 3.12 stdlib verifier.
- **Claim Status:** Observation for all ELF FDE extents, `.text` bytes, unique tail-jump caller `0x2ec331a` inside FDE `42914` (`0x2ec3260..0x2ec33e0`, `SerializeMap::serialize_entry`), all 5 direct call targets (`0x2ee1ee0` `write_u64` FDE `43125`; `0x2ef3770` `RawVecInner::reserve::do_reserve_and_handle` FDE `43261`), and compiled object comparison. Clean-room helper crate and symbol names (`ser_core`, `ser_json`, `JsonSerializer`, `write_u64_vec`) are placeholders grounded in observed ABI and call edges, not recovered private identifiers.
  **Comparison status:** exact **`205 / 205 B`** extent, **`185 / 205 B` (`90.24%`)** raw-equal, **`185 / 185 B` (`100.00%`)** non-relocation bytes equal (`relocation_qualified = true`) across the five 4-byte `R_X86_64_PLT32` direct call fields (`+0x29`, `+0x4d`, `+0x87`, `+0xa5`, `+0xc3`). **No window is registered in `research/byte-windows.json` (or `research/byte-windows/*.json`) and no existing or pinned file is modified.**

## Bounded Question

What are the exact binary semantics, caller provenance, external call witnesses, and clean-room `rustc 1.95.0` machine-code match for the uncovered node #115 FDE `0x2f01d50..0x2f01e1d` (`205 B`, FDE index `43325`, FDE VA `0xda41ec`, `CIE 0xca6ed8`, `LSDA = None`), sitting directly between registered siblings `0x2f01c60` (`[Side; 2]`) and `0x2f01e20` (`[Scale; 2]`)?

## Observations

1. **Unique Caller Edge:** Binary-wide scan of `.text` confirms **0** direct `E8` callers and **1** direct `E9` tail-jump caller at `0x2ec331a` inside FDE `42914` (`0x2ec3260..0x2ec33e0`, `node115-w20-serde-json-a-2ec3260`, `SerializeMap::serialize_entry` for `spotMeta` universe-row `"tokens"`).
2. **Buffer Setup & Infallible `[` / `,` / `]` Fast Paths (`+0x00..+0x72`):** Loads `r14 = rdi` (`&[u64; 2]`) and `rbx = [rsi]` (`&mut Vec<u8>`), checks `cap == len` (`cmp [rbx], rsi`), writes `[` (`0x5b`), `,` (`0x2c`), and `]` (`0x5d`) via `mov byte ptr [rax+rsi], imm8; inc rsi; mov [rbx+0x10], rsi`, and returns `Ok(())` (`xor eax, eax`, `LSDA = None`).
3. **5/5 Direct Call Witnesses (`R_X86_64_PLT32`, width `4`):**
   - `+0x28` (`reloc +0x29..+0x2d`) and `+0x4c` (`reloc +0x4d..+0x51`): call `0x2ee1ee0..0x2ee2092` (`FDE 43125`, `node115-json-vec-integers-2ee1ee0`, `write_u64`) for `pair[0]` (`[r14]`) and `pair[1]` (`[r14+0x8]`).
   - `+0x86` (`reloc +0x87..+0x8b`), `+0xa4` (`reloc +0xa5..+0xa9`), and `+0xc2` (`reloc +0xc3..+0xc7`): three cold capacity-growth paths invoking `0x2ef3770..0x2ef37fe` (`FDE 43261`, `node115-coll-w12-2ef3770`, `RawVecInner::reserve::do_reserve_and_handle(buf, len, 1, 1, 1)`).

## Clean-Room Reconstruction & Honest Scope

- `harness/ser_core/src/lib.rs`, `harness/ser_json/src/lib.rs`, and `harness/src/main.rs` (`#![forbid(unsafe_code)]`, zero external crates) reconstruct `<[u64; 2] as Serialize>::serialize` against `&mut JsonSerializer<&mut Vec<u8>>`.
- `tools/byte_progress.py::compare` confirms `205 / 205 B` exact extent, `185 / 205` raw-equal (`90.24%`), `185 / 185` non-relocation bytes equal (`100.00%`), `non_relocation_difference_offsets = []`, and `relocation_qualified = true`.
- Limits: caller `0x2ec3260` and callees `0x2ee1ee0` / `0x2ef3770` are already registered independently outside this packet; no captured binary is executed; compiled bytes are stored as plain UTF-8 hex (`body.hex`); and neither `research/byte-windows.json` nor `research/byte-windows/*.json` is edited.

## Evidence

Change types: non-ui

Test results: Linux x86-64, Python 3.12.3, `rustc 1.95.0 (59807616e 2026-04-14)`. Commands below pass offline; raw output is captured in `offline.log`.

Proof of change: Adds the first static binary witness and `185/185` non-relocation byte match for uncovered node #115 FDE `0x2f01d50..0x2f01e1d` (`205 B`), verified by 5 Rust unit tests, 4 Python unittest cases, and 6/6 single-byte tamper controls with zero edits to existing or pinned files.

Runtime logs: See [offline.log](offline.log) and [evidence.json](evidence.json). No captured binary was executed.

```sh
P=research/work-items/RE-015-node115-spot-meta-token-pair-2f01d50
cargo +1.95.0 test --offline --locked --manifest-path "$P/harness/Cargo.toml"
python3 -B "$P/verify.py" --check --controls --rebuild
python3 -B tools/run_tests.py tests --only tests/test_info_api_spot_meta_token_pair_2f01d50_115.py
(cd "$P" && sha256sum -c MANIFEST.sha256)
```
