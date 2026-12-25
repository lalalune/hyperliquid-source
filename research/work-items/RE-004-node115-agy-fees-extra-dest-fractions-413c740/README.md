# RE-004: node #115 `extra_destination_fractions` rmp-serde sequence writer (`0x413c740`)

- **Component ID**: `fees` (GitHub issue `#3913`, `RE-004`). Closes the last unmatched `.eh_frame` FDE in `RE-004-node115-fees-function-inventory/inventory.tsv`.
- **Target**: Linux x86-64 `hl-node` #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- **Window**: complete `.text` FDE `[0x413c740, 0x413ccd5)` (`1,429 B`, 298 instructions).
- **Result**: **1,429 / 1,429 B** exact length, **1,345 / 1,345** fixed bytes equal outside **21** bound ELF relocation fields (`0` non-relocation diffs, `1,353 / 1,429` raw-equal bytes).

## Target observations

- Sole `.text` caller: `0x37bb7a7` inside FDE `[0x37bb6a0, 0x37bb7b8)`, which writes the 27-byte field name `extra_destination_fractions` (`0x79c682`) and constructs a hybrid `L1Map` iterator over 32-byte `(User, V)` entries (`shl rdx, 5`, value at `+0x18`).
- Direct tuple serialization calls `0x41cf6c0` (20-byte `User` hex encoder, shared with `0x413d530`), `0x41d0f90` (value writer), and `0x41d3f60` (`Tuple::end`). Buffered mode calls `0x41ce910`, `0x41d03d0`, and `0x41d4150`. Tree iteration calls `0x37c7260` out of line.

## Reconstruction and assumptions

- Independently authored Rust in `harness/bin/src/main.rs` compiled with `rustc 1.95.0`, `opt-level = 3`, `overflow-checks = true`, `lto = "thin"`, using only repository-vendored crates (`0` `registry+` entries in `harness/Cargo.lock`), a zero-C `_rjem_*` `GlobalAlloc` shim (`alloc_shim.rs`), and the four `#[inline(...)]` hints in `rmp-serde-1.3.0/src/encode.rs` established by `RE-009-i3923-abci-referral-sequence`.
- `User` (`[u8; 20]`, hex-encoded via vendored `impl-serde 0.4.0`), `Frac` (8-byte, 8-byte-aligned stand-in), and `Visible<T>` (retaining tuple element/end boundaries) are layout/boundary stand-ins; only the `collect_seq` FDE `[0x413c740, 0x413ccd5)` is registered. Nothing from `hl-node` is executed.

## Reproduce and verify

```sh
CARGO_HOME=/tmp/empty-cargo-home python3 -B research/work-items/RE-004-node115-agy-fees-extra-dest-fractions-413c740/verify.py --rebuild --check
(cd research/work-items/RE-004-node115-agy-fees-extra-dest-fractions-413c740 && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests.test_agy_fees_extra_dest_fractions_413c740_115 -v
```
