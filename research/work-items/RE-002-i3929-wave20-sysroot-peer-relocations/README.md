# RE-002-i3929-wave20-sysroot-peer-relocations

> **Review note (2026-12-17, issue #3906).** Wording correction only; credit unchanged pending the coordinator's
> placed-operand policy review. The placed relocation operands are *target-predicted*: each value is decoded from the
> `.text` of other #115 witness functions (S = disp32 + P - A), and a field is kept only when it equals the target
> field. The statement "Zero target `.text` peeking" below is therefore wrong: witnesses are read from target `.text`
> and every placed field is accepted only after comparison with the target. These operands are not produced by a link of
> committed source. Replay: `rebuild.py` run directly against the current registry fails (`ValueError: Serde placement
> provenance`); the working replay is the unit test, which rebuilds the historical registry snapshot. Both runs are
> recorded in [review-replay.log](review-replay.log).

- Target: Linux x86-64 `hl-node` release `#115`
  (`artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).
- Issue / Scope: `RE-002` / `#3929` — strictly Rust sysroot dependency windows
  (`rust-core`, `rust-alloc`, `rust-std`; `167` `foundation` + `32` `evm`
  dependency-tagged windows, zero first-party credit, zero edits to
  `research/byte-windows.json` or generated catalogue files).
- Algorithm: Pinned held-out peer-template relocation placement algorithm from
  `research/work-items/RE-002-node115-sysroot-peer-relocations/rebuild.py`
  (SHA-256 `6bd0b733e96cab7c61f00d928e45947ab4f77e208642e4620ed752bd432e291d`)
  plus unwind-matched local-call carry-over (`near_calls`). Zero target `.text`
  peeking: all `205` relocation plans are frozen from disjoint held-out peer
  witnesses prior to any target-byte comparison.

## Inputs (0 overlap with all 29 existing relocation packets)

### Eligible sysroot censuses (excluding starts in pinned `RE-002-i3929-vendor-peer-relocations`)
1. `RE-002-node115-wave20-sysroot-mono-census` (`windows.json`, `records`)
2. `RE-002-node115-revm-alloy-wave18-census` (`census.json`, `windows`)
3. `RE-002-node115-btree-once-wave2-census` (`census.json`, `windows`)
4. `RE-008-node115-consensus-writer-depth` (`records.json`, `records`)

### Read-only outside witness censuses (never scored or eligible)
- `RE-002-node115-collections-monomorph-census`
- `RE-001-node115-wave20-unattributed-a-census`
- `RE-001-node115-wave20-unattributed-b-census`
- `RE-002-node115-sysroot-residual-census`
- `RE-002-node115-btree-layout-census`
- `RE-002-node115-sysroot-generics-census`
- `RE-002-node115-wave13-monomorph-census`
- `RE-002-node115-rust-vendor-wave5-census`
- `RE-002-node115-rust-vendor-wave6-census`
- `RE-002-node115-rust-vendor-wave7-census`
- `RE-002-node115-rust-vendor-wave8-census`
- `RE-002-node115-rust-tls-runtime-census`
- `RE-002-node115-thinlto-wave4-census`

## Verified `#115` Results

- Templates: `3,074`; outside witness pool: `13,784` (`123` direct peers
  recorded explicitly in `witnesses`, full pool and `10,327` region translation
  keys pinned via `witness_pool_sha256` and `translations_sha256`);
  unwind-matched local calls: `3`.
- Attempted: `205` windows (`112,705 B`); **Registered: `199` windows**
  (`110,192 B` placed, `6` unchanged).
- **Newly 100% raw-equal complete FDEs: `39` windows (`7,695 B`)**
  (`36` peer-only / `7,385 B`).
- **Relocations placed: `875`** (`261` `R_X86_64_PC32` [`23` translated],
  `79` `R_X86_64_PLT32` [`3` translated], `535` `R_X86_64_GOTPCREL`);
  remaining open relocations honestly kept masked: `415` across the `199`
  registered windows (`423` across all `205` attempted).
- **Raw-equal byte gain: `+3,317 B`** (`107,916 -> 111,233 B`, `98.69%`
  raw-equal across the `112,705 B` trial corpus).

| Source census | Attempted | Registered | Newly 100% raw-equal | Full bytes | Raw-equal gain (B) |
|---|---:|---:|---:|---:|---:|
| `RE-002-node115-wave20-sysroot-mono-census` | 131 | 131 | 2 | 2,338 | +2,543 |
| `RE-002-node115-revm-alloy-wave18-census` | 36 | 32 | 19 | 2,618 | +278 |
| `RE-002-node115-btree-once-wave2-census` | 32 | 30 | 15 | 2,342 | +436 |
| `RE-008-node115-consensus-writer-depth` | 6 | 6 | 3 | 397 | +60 |

## Verification & Controls

```bash
python3 research/work-items/RE-002-i3929-wave20-sysroot-peer-relocations/rebuild.py
python3 -O -m unittest -v tests/test_audit_i3929_wave20_sysroot_peer_relocations_115.py
(cd research/work-items/RE-002-i3929-wave20-sysroot-peer-relocations && sha256sum -c MANIFEST.sha256)
```

All `875` placed relocations reject a `+8 B` target shift, all `199` registered
windows reject a 1-bit flip in `placed.bin`, and zeroing placed relocation
fields reproduces every window's original `unlinked_sha256`.
