# RE-002-i11389-vendor-wave5

- **Target:** Linux x86-64 Hyperliquid node `#115`
  (`SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).
- **Scope:** Five uncovered vendored-crate `.eh_frame` FDEs (`#11389`, `+5,321 B`
  total, `0` overlaps against live `research/byte-windows.json` and shards):
  1. `0x24a5e80..0x24a619c` (`796 B`, `14` relocs, `742 B` raw-equal, `0` non-reloc diffs):
     `lru 0.16.3` `LruCache<Addr, Val8, foldhash::fast::RandomState>::capturing_put`
  2. `0x26f6360..0x26f67f0` (`1,168 B`, `25` relocs, `1,068 B` raw-equal, `0` non-reloc diffs):
     `indexmap 2.7.1` `Entry<[u8; 20], VA162>::or_default`
  3. `0x26f67f0..0x26f6bc5` (`981 B`, `22` relocs, `893 B` raw-equal, `0` non-reloc diffs):
     `indexmap 2.7.1` `Entry<[u8; 20], V64>::or_default`
  4. `0x26f6ff0..0x26f7476` (`1,158 B`, `23` relocs, `1,066 B` raw-equal, `0` non-reloc diffs):
     `indexmap 2.7.1` `Entry<[u8; 20], V232>::or_default`
  5. `0x26f7480..0x26f7942` (`1,218 B`, `23` relocs, `1,127 B` raw-equal, `0` non-reloc diffs):
     `indexmap 2.7.1` `Entry<[u8; 20], VS2>::or_default`

## Build & Verification

- Pure `#![forbid(unsafe_code)]` Rust harness under `harness/` with pinned
  permissive crates (`indexmap = "=2.7.1"`, `hashbrown = "=0.15.2"`,
  `lru = "=0.16.3"`, `tikv-jemallocator = "=0.6.0"`), offline `--locked`
  `Cargo.lock` (17 packages, zero `signal-hook-registry`).
- Built with `rustc 1.95.0 (59807616e 2026-04-14)`, `opt-level = 3`,
  `lto = "thin"`, `overflow-checks = true`, `codegen-units = 2`,
  `target-cpu = x86-64`, `-C save-temps` to extract post-ThinLTO `.rcgu.o`
  bodies and ELF `.rela.*` relocations without target `.text` peeking.
- Run `python3 -B -O research/work-items/RE-002-i11389-vendor-wave5/verify.py`
  for full deterministic double-build, Rust unit tests, and 5 source negative
  controls (one per target FDE).
