# RE-007 #3920 · DEX book entry constructor `Book::new` (`0x38cca40` and `0x23e6390`)

Linux x86-64 `hl-node` #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component: `dex-registry`. MIT. Offline only: no captured binary is executed.

**Result: relocation-qualified match for both complete FDEs (2 windows, 954 B).**
Rebuilding `Book::new` from the real `#115` `#[repr(Rust)]` 8-field declaration order
(`halfs`, `oid_to_key`, `cloid_tracker`, `bod`, `asset`, `user_states`,
`last_trade_px: NonZeroU64`, `total_sz`) resolves the remaining five-instruction
register-allocation and store-order discrepancy left open by
[RE-007-node115-dex-book-ctor-same-extent](../RE-007-node115-dex-book-ctor-same-extent/README.md).
The superseded `node115-dex-book-ctor-38cca40` candidate is retained verbatim in
`prior_candidate`, and the second monomorph/CGU copy `0x23e6390` (listed as open in
[RE-007-node115-dex-registry-function-inventory](../RE-007-node115-dex-registry-function-inventory/README.md))
is registered alongside it. Partial progress only; the `dex-registry` identity gate
remains open.

## Observations (`offline.log`)

- **0x38cca40..0x38ccc1d** (477 B, caller `0x3f10952` in `node115-fp-dexreg-push-book-3f10940`):
  434/434 non-relocation bytes equal (`relocation_qualified=True`, 437/477 raw-equal),
  28/28 LSDA bytes equal at `0x2d04f8`, 10/10 relocation destinations verified against `#115`:
  - `+0x062/+0x06e/+0x110/+0x11b`: `0x646f048` / `0x646f058` (`.data.rel.ro`, `.rela.dyn` R_X86_64_RELATIVE addend `0x450150`, empty hashbrown group)
  - `+0x07a`: `GOTTPOFF` IE->LE relaxed `tpoff=-1104` (`RandomState::new::KEYS`)
  - `+0x1b1`: `0x3f11000` (`node115-w13-mono-3f11000`, `rust-std` lazy TLS `get_or_init_slow`)
  - `+0x1c3`: `0x38eea60` (`node115-w20-vendored-deps-38eea60`, `drop_in_place<FastSeqMap>`)
  - `+0x1cb`: `0x38ed080` (`node115-core-foundation-adapters-38ed080`, `drop_in_place<SideMap<Half>>`)
  - `+0x1d3`: `0x63f0a50` (`_Unwind_Resume@plt`)
  - `+0x1d9`: `0x64df4c0` (`.rela.dyn` R_X86_64_RELATIVE addend `0x1680cab`, `panic_in_cleanup`)
- **0x23e6390..0x23e656d** (477 B, caller `0x2c53c01` in FDE `0x2c53850..0x2c54190`):
  434/434 non-relocation bytes equal (`relocation_qualified=True`, 438/477 raw-equal),
  28/28 LSDA bytes equal at `0x218ca8`, 10/10 relocation destinations verified against `#115`:
  - `+0x062/+0x06e/+0x110/+0x11b`: `0x642edb0` / `0x642edc0` (`.data.rel.ro`, `.rela.dyn` R_X86_64_RELATIVE addend `0x450150`)
  - `+0x07a`: `GOTTPOFF` IE->LE relaxed `tpoff=-1104` (`RandomState::new::KEYS`)
  - `+0x1b1`: `0x26a0430` (`node115-w13-mono-26a0430`, `rust-std` lazy TLS `get_or_init_slow`)
  - `+0x1c3`: `0x242cc40` (`node115-w20-vendored-deps-242cc40`, `drop_in_place<FastSeqMap>`)
  - `+0x1cb`: `0x242d670` (`node115-xcopy-242d670`, `drop_in_place<SideMap<Half>>`)
  - `+0x1d3`: `0x63f0a50` (`_Unwind_Resume@plt`)
  - `+0x1d9`: `0x64df4c0` (`.rela.dyn` R_X86_64_RELATIVE addend `0x1680cab`, `panic_in_cleanup`)
- Whole-binary scan across all 135,313 `.eh_frame_hdr` FDEs finds exclusively `0x23e6390` and `0x38cca40`.
- Single-bit mutation controls reject every single one of the 434 non-relocation byte offsets on both windows, and +1-byte shifted extents fail comparison.
- Build/layout controls (`controls.sh`): `codegen-units=1` inlines the KEYS initializer (466 B); replacing `NonZeroU64` with `u64` breaks the `#115` `#[repr(Rust)]` field offset layout (`last_trade_px` at `+0x108` vs `asset` at `+0x110`).

## Why the 5-instruction gap closed

In `#115`, `struct Book` is a `#[repr(Rust)]` struct whose fields are declared in serde order:
`halfs`, `oid_to_key`, `cloid_tracker`, `bod`, `asset`, `user_states`, `last_trade_px`, `total_sz`
(cf. `RE-008-fam-a-order-decoders/state/l/src/book.rs`).
Because `rustc` groups 8-byte-aligned fields by niche class while preserving source order within
each group, `Vec`-backed fields (`oid_to_key` +0x00, `cloid_tracker` +0x38, `bod` +0x80) come
first, then `L1Map`-backed fields (`halfs` +0xa8, `user_states` +0xe8), then `NonZeroU64`
`last_trade_px` (+0x108), and finally non-niche `asset` (+0x110) and `total_sz` (+0x118).
Meanwhile, MIR evaluates and stores struct literal fields in source declaration order: `asset`
(`+0x110`, `rsi`) is stored before `user_states` (`+0xe8`), and `last_trade_px` (`+0x108`, `rdx`)
is stored after `user_states`. That live-range order gives `r14 = rdx`, `r15 = rsi`, `rbx = rdi`
and matches every instruction and all 28 LSDA bytes.

## Unknowns and limits

- Inner payload types (`Level`, `BookOrders` slab element, `CloidTracker` value, `user_states`
  value) are layout stand-ins; only the outer `Book` layout and constructor code are established
  by this match.
- `co1..co5` and `ds1..ds3` in `harness/src/main.rs` are ThinLTO build devices to keep
  `RandomState::new`'s lazy TLS initializer and `SideMap<Half>` drop out of line.
- Exact linked operand placement (raw-equal) and whole-component unwind/data closure remain open.

## Reproduce

From the repository root on x86-64 Linux (Python 3.12, `pyelftools`, `rustc 1.95.0`):

```sh
python3 research/work-items/RE-007-node115-dex-book-ctor-match/check.py
python3 research/work-items/RE-007-node115-dex-book-ctor-match/extract.py work/dex-book-ctor-match-recheck --check
sh research/work-items/RE-007-node115-dex-book-ctor-match/controls.sh work/dex-book-ctor-match-controls
```
