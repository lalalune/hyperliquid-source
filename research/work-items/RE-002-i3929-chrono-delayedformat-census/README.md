# RE-002-i3929-chrono-delayedformat-census

- **Issue**: `#3929` (Node #115 acceptance audit: unmatched pure-vendor `.text` FDE coverage)
- **Target**: `artifacts/node/115/hl-node` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Compiler**: `rustc +1.95.0 (59807616e 2026-04-14)` (`--release --offline --locked --target x86_64-unknown-linux-gnu`, `opt-level = 3`, `overflow-checks = true`, `lto = "thin"`, `RUSTFLAGS="-C save-temps"`, `tikv-jemallocator 0.6.0` global allocator)
- **Attribution**: `dependency = "vendored-crates"`, `component = "foundation"` (0 first-party credit, 0 sysroot credit, 0 gate flips).
- **Claim status**: observation (static parsing and a local rebuild; the captured binary is never executed).

## Summary

`chrono 0.4.38` `<DelayedFormat<StrftimeItems> as core::fmt::Display>::fmt` is generic, so each
node #115 crate that formats a timestamp gets its own copy. Five identical copies (14,641 B each)
were the largest unmatched chrono FDEs left in the occupied-interval scan.

| FDE | Bytes | Raw-equal | Relocations |
| --- | ---: | ---: | ---: |
| `0x17514e0` | 14,641 | 13,559 | 271 |
| `0x2e41fb0` | 14,641 | 13,563 | 271 |
| `0x41cae90` | 14,641 | 13,661 | 271 |
| `0x473c830` | 14,641 | 13,767 | 271 |
| `0x4ee55d0` | 14,641 | 13,663 | 271 |
| **Total** | **73,205** | **68,213** | |

All five are relocation-qualified against one rebuilt body (`bodies.bin`, 1 unique body).
Each carries only `z_vendor/chrono` `core::panic::Location` references
(`format/formatting.rs:210,213,571`, `naive/date/mod.rs:1489`, `naive/internals.rs:264`) and no
first-party Location.

## Observations (binary-backed)

- No direct `call`/`jmp` reaches any copy. They are referenced only by `lea` (3, 98, 4, 2 and 52 sites),
  i.e. passed as a `fmt::Arguments` formatter pointer.
- Caller `0x22ed1f0` builds the formatted value with remainder `"%Y-%m-%dT%H:%M:%S%.3fZ"` (`.rodata`
  `0x5eadb2`, length 22), an empty `queue` and `off = None` (niche `0x8000000000000000`), i.e.
  `DelayedFormat<StrftimeItems>` from `NaiveDateTime::format`, next to Location `l1/src/abci/state.rs:201`.
- The copies call `0x1621f30` out of line. That FDE is already placed as chrono 0.4.38
  `StrftimeItems::next` (4,548 B) by `RE-002-node115-thinlto-std-vendor-census`.
- chrono 0.4.45 is rejected: its `next` is 4,979 B, `fmt` is 14,107 B and its source lines do not match the Location lines.

## Build-context finding

A harness whose only `Vec` growth is `String` produced a 13,543 B `fmt`. LLVM constant-specialized
`RawVecInner::reserve::do_reserve_and_handle` to drop its element size/align arguments. In node #115 every
one of the 99 reserve calls passes `ecx = 1, r8d = 1`. Adding `Vec<u64>` and `Vec<[u8; 24]>` reserve callers
to the same crate (`grow64`, `grow24`) keeps the arguments and gives the exact 14,641 B body. Matching
generic vendor code instantiated in node #115 crates therefore needs a multi-layout allocation context in the harness crate.

## Unknowns and open leads

- The crate-local `OffsetFormat::format` copy at `0x16e37c0` (1,791 B) is not matched: the harness
  gives 1,780 B with a different block layout, which depends on CGU context. Not placed.
- The `do_reserve_and_handle` copy at `0x16e0cd0` (142 B) is `alloc` sysroot code. It gets no credit here.
- Which first-party crates own the five copies is not established here; this packet does not assign them.

## Reproduction & Verification

```bash
CARGO_TARGET_DIR=work/cdf-target RUSTFLAGS="-C save-temps" \
  cargo +1.95.0 build --release --offline --locked --target x86_64-unknown-linux-gnu \
  --manifest-path research/work-items/RE-002-i3929-chrono-delayedformat-census/harness/Cargo.toml
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-002-i3929-chrono-delayedformat-census/census.py \
  --generate work/cdf-target/x86_64-unknown-linux-gnu/release/deps
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-002-i3929-chrono-delayedformat-census/census.py --verify
(cd research/work-items/RE-002-i3929-chrono-delayedformat-census && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v tests/test_audit_i3929_chrono_delayedformat_census_115.py
```

Raw verification output is in [offline.log](offline.log).
