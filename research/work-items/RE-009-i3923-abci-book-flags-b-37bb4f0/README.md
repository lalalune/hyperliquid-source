# RE-009-i3923-abci-book-flags-b-37bb4f0

- **Target:** Linux x86-64 Node `#115` (`artifacts/node/115/hl-node`), SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Component / Issue:** `abci` (`#3923`)
- **Window:** `node115-fp-i3923-abci-book-flags-b-37bb4f0` — `0x37bb4f0..0x37bb695` (**`421 B`** complete `.eh_frame` FDE, **`388 / 421 B = 92.16%`** raw-equal, **`10`** ELF `SHT_RELA` relocations, **`0` non-relocation diffs**)

## Semantics

Clean-room `#![forbid(unsafe_code)]` Rust reconstruction of the `BookFlags.b` MessagePack field serializer (`<rmp_serde::encode::Compound<W, C> as serde_core::ser::SerializeStruct>::serialize_field`), called directly from `0x3699def` (`BookFlags::serialize`, `RE-010-p15-bookflags-abci-copy`). `InnerB` (88 B) holds two `#[serde(skip_serializing_if = "Option::is_none")]` fields: `e: Option<f64>` at `+0x00` and `er: Option<Er72>` at `+0x10` (72 B, non-zero niche at `+0x30` -> `InnerB + 0x40`).

## Verification

- `python3 -B -O research/work-items/RE-009-i3923-abci-book-flags-b-37bb4f0/verify.py --check --double-build` (offline `--locked`, empty `CARGO_HOME`, 100% repo-vendored crates, `2/2` Rust unit tests, deterministic double-build, `4/4` byte + compiled-source negative controls rejected).
- `python3 -B -O -m unittest tests/test_abci_i3923_book_flags_b_37bb4f0_115.py`.
