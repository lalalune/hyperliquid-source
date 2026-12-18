# RE-001 #3920 · Dex-registry one-day window test (0x3be11d0)

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF virtual addresses. The captured program was never run.

- Component: `dex-registry` (#3920). The function was on the risk-p02 part list (#3916) only because of where it
  sits in the address space. Its part-list label ("risk struct visit_bytes [oraclePxs, ...]") came from a neighbour.
- Claim: the complete .eh_frame FDE `0x3be11d0..0x3be132a` (346 B) compares relocation-qualified with a
  Rust 1.95.0 build of `other < saturating_add(&row.t, 86_400 s)`. Here `row.t` is the `NaiveDateTime` at `+0x60`,
  and `saturating_add` is `checked_add_signed(..).unwrap_or(NaiveDateTime::MAX)` in a helper crate.
  318/346 bytes are raw equal, and 318/318 are equal outside the seven relocation fields.
  All seven destinations are checked in the target. One new window, no raw-equal window, no mismatch.

## Reproduce

From the repository root on Linux x86-64 with Python 3.12, pyelftools 0.33, GNU c++filt and Rust 1.95.0:

```sh
d=research/work-items/RE-001-i3920-dexreg-within-day
python3 "$d/verify.py"
CARGO_TARGET_DIR=work/wd cargo +1.95.0 test --release --offline --locked --manifest-path "$d/Cargo.toml"
python3 tests/test_dexreg_within_day_115.py
sha256sum -c "$d/MANIFEST.sha256"
```

`verify.py` builds the packet workspace twice from empty Cargo homes. The build uses opt-level 3, overflow checks,
ThinLTO with 16 codegen units, chrono 0.4.38 from `src/node115-base/vendor`, v0 symbols and saved objects. It
extracts `within_day`, requires the two builds to be identical, compares it with the target and rejects nine
corruptions. `--write` refreshes `body.bin` and `records.json`. [offline.log](offline.log) is the raw output,
with the workspace prefix and cargo patch warnings removed.

## Source shape

```rust
pub fn within_day(row: &Row, other: &NaiveDateTime) -> bool {
    let t = row.t;
    let d = duration_from_secs(86400.0);
    let delta = TimeDelta::nanoseconds(i64::try_from(d.as_nanos()).unwrap_or(i64::MAX));
    *other < saturating_add(&t, delta)
}
```

- `saturating_add` comes from
  [RE-010-node115-exchange-three-bodies](../RE-010-node115-exchange-three-bodies/README.md). ThinLTO inlines it
  across the crate boundary. Only then do the three loads of `NaiveDateTime::MAX` stay pointer loads from `.rodata`
  (`0x4679d0`, `+4`, `+8`), as they are in node #115. If the expression is in the calling crate, they fold to immediates.
- `duration_from_secs` stands in for the foundation helper `0x15ed960` (`f64` seconds to `std::time::Duration`),
  which node #115 reaches through GOT slot `0x64e0f70`. It is `#[inline(never)]` in the helper crate, and only its
  signature affects the compared body. The nanosecond total is saturated to `i64::MAX` before
  `TimeDelta::nanoseconds` (128-bit multiply, `cmovae`, `cmovne`).
- `let t = row.t` before the call reproduces the early copy of the 12-byte timestamp. Writing `saturating_add(..) > *other`
  gives the mirrored `setg`/`seta` comparisons, so the operands are as written.

| Object offset | Built symbol | node #115 destination |
| ---: | --- | --- |
| 33 | constant `86400.0` (8 B) | 0x459ac0, bytes equal |
| 39 | `support::duration_from_secs` | GOT 0x64e0f70, RELATIVE to FDE 0x15ed960 |
| 132 | `NaiveTime::overflowing_add_signed` | GOT 0x64e0f78, RELATIVE to FDE 0x162a9a0 |
| 238 | `NaiveDate::add_days` | GOT 0x64e0aa0, RELATIVE to FDE 0x16290d0 |
| 289, 296, 303 | `NaiveDateTime::MAX` (12 B), date, frac and secs words | 0x4679d0, 0x4679d8, 0x4679d4, bytes equal |

## Callers and ownership

Node #115 reaches the function through GOT slot `0x64e7c78` (RELATIVE to `0x3be11d0`); a scan of .text finds no direct E8 call. The three indirect calls are at
`0x2c4b729`, `0x55b0ac6` and `0x55b67c6`, inside FDEs `0x2c47660..0x2c4d2e9`, `0x55aca20..0x55b271b` and
`0x55b2720..0x55b841b`. Those callers also call `dex_clearinghouses_get_by_name`, the HIP-3 sub-deployer selector
`0x469e170`, the `l1/dex_registry` asset flag update and the per-dex action mappers. That is why the window is filed
under `dex-registry`.

## Inferences and limits

- The owner type, the field name at `+0x60` and the meaning of `other` are not established. `Row` is a layout stand-in.
- The name of the foundation helper and its body are not reconstructed here. The window at `0x15ed960` is registered
  separately.
- No raw-equal claim: the seven fields are checked by destination and content, not counted as raw bytes.
