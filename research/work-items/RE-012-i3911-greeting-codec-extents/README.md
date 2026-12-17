# RE-012 #3911: Transport Greeting Codec & `maybe_block_in_place` Extent Reduction

- **Component:** `transport` (Issue `#3911`)
- **Target:** Linux x86-64 `hl-node` #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Status:** Observations (`0x2ce1590`, `0x4e49fc0`, `0x58619b0`, `0x2700cc0`, `0x2700010` exact spans & FDE bounds) separated from remaining unresolved gaps (`bincode_fork::EncodeError` 16-byte `Box<SystemTime>` drop arm and local-exec TLS relaxation).
- **Scope:** Root-cause analysis and first-party Rust alignment in `src/net-utils/src/gossip/greeting.rs`, `src/net-utils/src/tcp/write.rs`, and `src/net-utils/src/tcp/typed.rs` for 4 of the 18 registered `transport` extent mismatches (`0x2ce1590`, `0x58619b0`, `0x2700cc0`, `0x2700010`). No `research/byte-windows.json` or `research/progress.json` gate change is claimed.

## Observations (Node #115 ELF)

1. **`TcpGreeting::decode` (`0x2ce1590..0x2ce172e`, 414 B):**
   - Makes two separate calls to `u32::decode` (`0x2cd79c0`) at `0x2ce15ef` and `0x2ce1662`, with distinct error-return blocks for `BroadcastGroup` (`0x2ce16e8..0x2ce171a`) and `TcpId` (`0x2ce1680..0x2ce16e3`), matching independent `impl Decode for BroadcastGroup` and `impl Decode for TcpId` rather than inline `match decoder.read_u32()?` inside `TcpGreeting::decode`.
   - Implementing `Encode`/`Decode` independently on `BroadcastGroup` and `TcpId` in `src/net-utils/src/gossip/greeting.rs` eliminates the merged `movups xmm0` block and improves rebuilt size from **350 B -> 389 B** (gap reduced from `-64 B` to `-25 B` vs 414 B; remaining 25 B is backend tail-merge of the shared 4-store error return).

2. **`base/src/u.rs:531:9` `maybe_block_in_place` (`0x4e49fc0..0x4e4a1d6`, 534 B) & TCP encode/decode wrappers:**
   - The rejection encode wrapper (`0x58619b0..0x5861b2f`, 383 B) calls `0x4e49fc0` at `0x58619e0` (`test edx, edx; je 0x4e4a04b` -> direct `encode_to_vec_sized`, else `tokio::task::block_in_place` calling `0x5a9cf60` with `Location("base/src/u.rs", 531, 9)` at `0x649db00`).
   - The shared greeting encode wrapper (`0x2700cc0..0x2701045`, 901 B) inlines `maybe_block_in_place`, calling `0x24531c0` at `0x2700d05` with the same `Location("base/src/u.rs", 531, 9)` at `0x64375a8`.
   - Both encode wrappers set drop flag `r12b = 1` at `0x58619e5`, match `Result<Vec<u8>, EncodeError>` directly (`match result { Ok(bytes) => bytes, Err(_) => Vec::new() }`) without moving the error out of `[rsp]`, and clear `r12d` at `0x5861a99` before dropping `EncodeError`.
   - Extracting `maybe_block_in_place` and using `match result { Ok(bytes) => bytes, Err(_) => Vec::new() }` in `src/net-utils/src/tcp/write.rs` and `src/net-utils/src/tcp/typed.rs` reduces rebuilt extent gaps across all 3 wrappers:
     - `0x58619b0` (target 383 B): `689 B (+306 B)` -> `364 B (-19 B)` (with `#[inline(never)]` trial; helper `0x4e49fc0` rebuilds to `496 B` vs `534 B`, `-38 B` from initial-exec vs local-exec TLS).
     - `0x2700cc0` (target 901 B): `689 B (-212 B)` -> `821 B (-80 B)` (inlined trial).
     - `0x2700010` (target 1,473 B): `563 B (-910 B)` -> `1,165 B (-308 B)` (inlined trial; out-of-line split is `266 + 1,226 = 1,492 B`).

3. **Cross-component finding for `serialization` (`src/bincode-fork`):**
   - At `0x5861a87` (`be 10 00 00 00 48 89 c7 31 d2` = `mov esi, 0x10; mov rdi, rax; xor edx, edx` followed by `sdallocx`), node #115's `EncodeError` contains a 16-byte heap-allocated drop arm (`Box<SystemTime>` inside `EncodeError::InvalidSystemTime`, matching upstream bincode 2.0) that is currently inline (`Duration`) in `src/bincode-fork/src/error.rs`. That accounts for ~15 of the remaining 19 bytes on `0x58619b0`.

## Reproduce

```sh
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-012-i3911-greeting-codec-extents/verify.py
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests -p test_transport_i3911_greeting_codec_extents_115.py -v
cargo +1.95.0 test --offline --locked --manifest-path src/net-utils/Cargo.toml --all-features
```

## Results and Limitations

- **Verified:** All 9 exact instruction spans, 2 `base/src/u.rs:531:9` location records, and 7 FDE extents against pinned node #115 `a6e2897c...`, plus negative/corruption controls (digest mutation and single-byte instruction perturbation).
- **Remaining gaps:** Exact raw byte equality on these 4 windows remains blocked by (1) `bincode_fork::EncodeError` `Box<SystemTime>` layout in `src/bincode-fork`, (2) TLS relaxation (`initial-exec` vs `local-exec`) in `tokio::task::block_in_place`, and (3) LLVM backend tail-merge on `0x2ce1590`. No component gate (`mapped`/`built`/`behavior`/`identity`) is flipped by this packet.
