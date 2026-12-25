# RE-004 (`#3908`) p02i: perp twin of the two-record scale function, 0x50e9eb0

Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual
addresses. The node was read, never run. No acceptance gate changes.

## Question

Is `0x50e9eb0..0x50ea206` (854 B, uncompared) the perp counterpart of the spot function `0x50ea210`
that `RE-004-spot-scale-115` already matches, and can it be compiled from Rust?

## Result

Yes. The complete FDE is reproduced by `harness/l1/src/lib.rs::scale_50e9eb0`: 854 B, 806 raw-equal,
13 relocation fields, no difference outside them (`offline.log`, `census.py --verify`). A clean offline
`cargo` rebuild gives the same body (`census.py --rebuild`).

## Observations (node bytes)

- One direct caller, `0x51f9e53`, in the same parent function that calls the spot twin at `0x51fa8de`.
- Input: two 288-byte records at `rsi` and `rsi+0x120`. For each: an `Option<i64>`-like pair at +0/+8 (tag 1
  and a nonzero value select the conversion, else the amount is +0.0); the value is converted signed
  (`cvtsi2sd`) and divided by the binary64 power-of-ten table at `0x7c8b68` indexed by a byte.
- The byte comes from a 32-byte row at metadata `+8` (pointer) / `+0x10` (length), offset `+0x1d`. The
  index is `asset % 10000`, and `asset / 10000` must equal the word at metadata `+0x50`; otherwise
  `Option::unwrap` fails with Location `0x64768a8` = `l1/src/perp_meta.rs` line 163 column 38 (offline.log).
- Both records free a 32-byte-row buffer at +0xb8 (niche `0x8000000000000000`) and one inside an optional
  sub-record at +0x30 (tag 2 = none, buffer at +0x58). Unwinding drops the records through `0x50ee900`.
- The 144-byte result is two 72-byte rows: 16 bytes from record +0x10, the amount, record +0xf0, 20 bytes
  from +0xf8 and 17 bytes from +0x10c.

## Inferences

- Owner `assets`: the Location file is `l1/src/perp_meta.rs`, and the caller is the one that also scales spot
  records by token decimals. The asset-id split by 10000 matches the HIP-3 perp dex encoding.
- All type, field and function names are invented. Padding stands for bytes the function does not read.

## Modelling notes

- Copied from the spot model, with a perp `Meta::get` (dex check, then `Vec::get`), a signed `Option<i64>`
  amount and a small `to_f64` helper that returns 0.0 for a zero value before the lookup. Forms that test
  the zero value inline in `make` merged the two tests of the second record into one branch; looking the
  asset up after the integer conversion moved two instructions. These spellings were explored with a
  standalone `rustc` build that is not part of this packet; only the final body is claimed.
- Build: rustc 1.95.0, release, ThinLTO, overflow checks, `codegen-units = 4` for the model crate and
  `-C llvm-args=-inline-threshold=275` (the same reproduction setting as `RE-004-spot-scale-115`). These
  are reproduction settings; the original build flags are unknown.

## Limits

Relocation fields are masked in the comparison. `census.py --operands` prints, for every masked field, the
compiled symbol and the place #115 refers to (power table, `sdallocx` GOT slot, the `l1/src/perp_meta.rs`
Location, `unwrap_failed`, the record drop `0x50ee900` and `_Unwind_Resume`); they were read, not linked.
The record drop `0x50ee900` is registered elsewhere and is not credited here.

## Panic location (2026-12-23)

The one Location operand of 0x50e9eb0 (record 0x64768a8) is l1/src/perp_meta.rs:163:38 in node 115. The harness first reported it from l1/src/lib.rs. The Meta/Asset types and the lookup unwrap now sit in harness/l1/src/perp_meta.rs, with the unwrap on line 163, column 38 (set by padding; the other lines of that node file are not recovered). The body is unchanged: census --verify --rebuild still gives 854 B, 0 differences outside relocation fields, and tools/panic_locations_115.py reports no location missing from harness code (offline.log, 2026-12-23 section).
