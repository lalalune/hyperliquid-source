# RE-008: node #115 consensus block `Time` Debug

Issue #3914 (found on the l1-shared part list; the code belongs to `consensus`). Target: Linux x86-64 node #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
The binary is only read, never executed.

**Question:** what source produces the 392-byte function at `0x5960990`?

**Result:** a derived `Debug` on a newtype over `chrono::NaiveDateTime` (chrono 0.4.38). Compiled with rustc 1.95.0,
the body matches #115 instruction for instruction: all 352 bytes outside the 40 relocation bytes are equal
(357 of 392 raw-equal), and every relocation field resolves to the matching target object (below).

## Source

```rust
#[derive(Debug, Clone, Copy)]
pub struct Time(pub NaiveDateTime);
```

`harness/src/main.rs` also defines the `Block { tx_hashes, parent, time, proposer }` struct whose derived Debug
takes the `Time` vtable, as in #115. The harness profile is opt-level 3, overflow checks, thin LTO,
**codegen-units = 1**, jemalloc.

## Observations (target)

- `0x5960990` is only reached through a vtable at `0x64b6b40` (drop null, size 12, align 4, `fmt` at `+0x18`).
  The only code that takes that vtable is `<&Block as Debug>::fmt` at `0x5941bb0` (already registered, `consensus`,
  RE-008-node115-consensus-staking-logic-byte-matches), for the field named `time`. So the owner is `consensus`.
- The body writes `Time`, then `(`, or `(` plus a newline and a `PadAdapter` when the alternate flag is set, calls
  `NaiveDate` Debug (GOT `0x64e1158` -> `0x1628bc0`), writes `T`, calls `NaiveTime` Debug (GOT `0x64e1160` ->
  `0x162a760`) and closes. Both chrono functions are registered as chrono 0.4.38 windows.
- The `PadAdapter` vtable it uses (`0x64078f8`) holds the same size/align words as the harness, and its slots point
  to the registered `PadAdapter` `write_str`, `write_char` and `write_fmt`.

## Build observations (offline.log)

- rustc 1.95.0 with codegen-units = 1 gives 392 bytes and the match above.
- rustc 1.95.0 with codegen-units 2, 3, 4, 5, 8, 16, 32 and 256 gives 293 bytes: `<&NaiveDateTime as Debug>::fmt`
  stays out of line and is called twice. In this small harness only one unit keeps it inlinable. The node consensus
  crate is far larger, so codegen-units = 1 is a build device for this harness, not a claim about how the node was built.
- rustc 1.97.1 (not the recorded toolchain) with codegen-units = 16 also gives 293 bytes for this harness.

## Unknowns

- The module path of `Time` in the consensus crate, and whether `Clone`/`Copy` are derived (they do not change the bytes).
- Unwind records are left to the bulk unwind comparison.

## Reproduce

```bash
python3 research/work-items/RE-008-node115-consensus-time-debug/verify.py
(cd research/work-items/RE-008-node115-consensus-time-debug && sha256sum -c MANIFEST.sha256)
```

`verify.py` builds the harness with `cargo +1.95.0 rustc --release --offline --locked` and `-Csave-temps`, reads
the post-LTO object and the linked harness, and compares with `tools/byte_progress.py`. `--write` regenerates
`records.json` and `body.bin`.
