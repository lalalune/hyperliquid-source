# RE-002 #11389 — Vendored Crates Wave 8 (`futures-util`/`tracing` + `serde_core`/`rmp-serde`)

- **Target:** Linux x86-64 `hl-node` #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Component / Dependency:** `foundation` / `vendored-crates`
- **Toolchain:** `rustc 1.95.0 (59807616e 2026-04-14)`, `--offline --locked`, empty `CARGO_HOME`, `#![forbid(unsafe_code)]`, 100% repo-vendored crates (27 locked packages)
- **Claim status:** Observation (unlinked post-ThinLTO `.rcgu.o` bodies + ELF `SHT_RELA` relocation sites compared directly against Node #115 `.text` via `tools/byte_progress.compare`), plus stated scope and unknowns. No full-node equivalence or gate claim is made here.

## Scope & Results (3 Net-New Complete `.eh_frame` FDEs, `2,889 B`, `0` Non-Relocation Diffs)

1. **`node115-i11389-w8-measured-traced-poll-14fc040`** (`0x14fc040..0x14fc51f`, `1,247 B`):
   - `<Measured<tracing::instrument::Instrumented<Pin<Box<dyn Future<Output = ()> + Send>>>> as Future>::poll`
   - Repo-vendored `futures-util 0.3.31` (`AtomicWaker`, `ArcWake`, `waker_ref`), `tracing 0.1.41`, `pin-project-lite 0.2.19`.
   - `Measured<T>` is `!Unpin` (`#[pin] _pin: PhantomPinned`), matching the observed `0x14fc0ef`/`0x14fc109` memory reloads and `saturating_sub` `cmovae` across `lock incq`, with `#[repr(C)] Metrics` field offsets `0x10..0xb8` and `WakeState::register_and_waker`.
2. **`node115-i11389-w8-measured-plain-poll-14fc520`** (`0x14fc520..0x14fc956`, `1,078 B`):
   - `<Measured<Pin<Box<dyn Future<Output = ()> + Send>>> as Future>::poll`
   - Plain (non-traced) sibling closing the entire `0x14fc03e..0x14fc960` gap.
3. **`node115-i11389-w8-serde-core-btreeset-u32-visit-seq-1847cb0`** (`0x1847cb0..0x1847ee4`, `564 B`):
   - `<serde_core::de::impls::BTreeSetVisitor<FourByte> as Visitor>::visit_seq<SeqDeserializer<Copied<slice::Iter<u8>>, rmp_serde::decode::Error>>`
   - Repo-vendored `serde_core 1.0.229`, `rmp-serde 1.3.0`, `tikv-jemallocator 0.6.0` (built with `-C codegen-units=4` and upstream `rlib` crate `u` keeping `VacantEntry::insert_entry` out-of-line).

## Controls & Verification

- Deterministic double-build (`--double-build`) with empty `CARGO_HOME` and `--offline --locked`.
- 3 Rust unit tests (`cargo +1.95.0 test --offline --locked --lib -p u` and `--bin b_fc`).
- 3 compiled source negative controls (`measured_traced_remove_phantom_pinned_14fc040`, `measured_plain_swap_slow_before_nanos_14fc520`, `btreeset_u32_to_u64_key_1847cb0`) + 3 non-relocation byte-flip negative controls, all rejected fail-closed.
- Exact replay: `python3 -B -O research/work-items/RE-002-i11389-vendor-wave8/verify.py --check` and `python3 -B -O -m unittest tests.test_i11389_vendor_wave8_115 -v`.

## Unknowns

- The domain identity of the 4-byte `Ord` element type represented by `FourByte(u32)` in `0x1847cb0` is constrained only to 4-byte size/alignment, `u32` `Ord` comparison, and default `Visitor::visit_u8` error behavior.
- Unlinked object relocations are verified at exact `SHT_RELA` offsets/widths/kinds/addends; link-time destination binding is not claimed by this packet.
