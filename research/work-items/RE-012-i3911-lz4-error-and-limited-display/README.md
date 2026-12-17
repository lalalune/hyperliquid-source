# RE-012-i3911-lz4-error-and-limited-display

Issue: `#3911` (`Node #115 acceptance: Network transport (transport)`)
Component: `transport` (`net_utils` LZ4 decompression error path & `LimitedDisplay<&usize>`)
Target: `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (`105,896,032` bytes, Linux x86-64 ELF64)

## Scope and Findings

Reconstructs and matches **11 brand-new, strictly disjoint unmatched `.text` FDEs (`+1,549 B`)** directly bound by call-graph / vtable edges to `net_utils`'s `decompress_lz4` (`0x477f8c0..0x4780322`) using `cargo +1.95.0 --release --offline --locked` (`lz4_flex 0.11.6`, `anyhow 1.0.86`, `node115-base`, `tikv-jemallocator 0.6.0`, `-C opt-level=3 -C overflow-checks=yes -C lto=thin`):

### 1 First-Party `transport` FDE (`+120 B`, `0` non-relocation diffs)
1. **`node115-fp-i3911-limited-display-usize-4769ef0`** (`0x4769ef0..0x4769f68`, `120 B`, `5` relocs)
   - `<node115_base::limited_display::LimitedDisplay<&usize> as core::fmt::Debug>::fmt`, referenced via `lea` at `0x47801f2` inside `decompress_lz4` for formatting `buf.len()`, `uncompressed_size`, and `max_len`.

### 10 Direct `vendored-crates` Callees (`+1,429 B`, `0` non-relocation diffs)
2. **`node115-i3911-lz4-decompress-error-display-4753c10`** (`0x4753c10..0x4753ce0`, `208 B`, `8` relocs) — `<lz4_flex::block::DecompressError as core::fmt::Display>::fmt` (`lz4_flex 0.11.6`, loaded via GOT `0x64eaff0` at `0x47800c7`)
3. **`node115-i3911-lz4-decompress-error-debug-4775890`** (`0x4775890..0x47759eb`, `347 B`, `13` relocs) — `<lz4_flex::block::DecompressError as core::fmt::Debug>::fmt` (`lz4_flex 0.11.6`)
4. **`node115-i3911-lz4-anyhow-format-err-477e770`** (`0x477e770..0x477e7b2`, `66 B`, `5` relocs) — `anyhow::__private::format_err("decompress_lz4 failure: {}")`, called at `0x47800de`
5. **`node115-i3911-lz4-anyhow-msg-string-4775b40`** (`0x4775b40..0x4775bae`, `110 B`, `4` relocs) — `anyhow::Error::msg<String>`, called at `0x4780242` and `0x477e795`
6. **`node115-i3911-lz4-anyhow-msg-str-4775bb0`** (`0x4775bb0..0x4775be3`, `51 B`, `2` relocs) — `anyhow::Error::msg<&str>`, tail-called at `0x477e7ad`
7. **`node115-i3911-lz4-anyhow-from-decompress-err-4775f10`** (`0x4775f10..0x4775f3b`, `43 B`, `2` relocs) — `From<DecompressError> for anyhow::Error`, called at `0x477ffcb`
8. **`node115-i3911-lz4-anyhow-construct-string-4775c90`** (`0x4775c90..0x4775d37`, `167 B`, `6` relocs) — `anyhow::Error::construct<MessageError<String>>`, called at `0x4775b81`
9. **`node115-i3911-lz4-anyhow-construct-decompress-err-4775d40`** (`0x4775d40..0x4775df0`, `176 B`, `6` relocs) — `anyhow::Error::construct<DecompressError>`, called at `0x4775f2e`
10. **`node115-i3911-lz4-anyhow-construct-str-4775df0`** (`0x4775df0..0x4775e9b`, `171 B`, `6` relocs) — `anyhow::Error::construct<MessageError<&str>>`, called at `0x4775bd4`
11. **`node115-i3911-lz4-anyhow-drop-string-4775000`** (`0x4775000..0x477505a`, `90 B`, `4` relocs) — `drop_in_place::<ErrorImpl<MessageError<String>>>`

## Reproduction

```bash
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-012-i3911-lz4-error-and-limited-display/rebuild.py --self-test
(cd research/work-items/RE-012-i3911-lz4-error-and-limited-display && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v tests/test_transport_i3911_lz4_error_and_limited_display_115.py
```
