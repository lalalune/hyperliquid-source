# RE-006-i3915-books-order-eval-and-pair-wave2: 3 Node #115 First-Party `orderbook` Business-Logic FDE Byte Matches

## Target & Provenance

- **Component**: `orderbook` (`l1/src/books.rs:14:16`, GitHub Issue `#3915`, work queue `RE-006`).
- **Target binary**: Linux x86-64 `artifacts/node/115/hl-node` (`105,896,032` bytes), SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- **Claim status**:
  - **Observation**: `.eh_frame` FDE extents (`work/index/node-115-fde.tsv`), `.rodata`/`.data.rel.ro` `core::panic::Location` provenance (`l1/src/books.rs:14:16`), exact struct offsets (`Book` stride `288 B`, `last_trade_px` `+0x108`, perp `Books` `+0x3ae0/+0x3ae8`, spot `Books` `+0x4650/+0x4658`, `SlabOrder272` stride `0x110`, 20-byte `user` at `+0xf8`, `Result` `Ok` niche `0x1a2` over `align(16)` 112-byte `Err`), and zero non-relocation byte diffs against `hl-node` #115.
  - **Inference**: Symbolic Rust identifiers (`ob_books_pair_285`, `ob_eval_perp_404`, `ob_eval_spot_404`, `OidEntry24`, `SlabOrder272`, `BigErr112`).
  - **Unresolved**: Cross-CGU callees behind the 20 ELF relocation slots (`80` relocation bytes); full `orderbook` component `identity` gate remains `false`.
- **Toolchain**: `rustc 1.95.0 (59807616e 2026-04-14)`, 100% offline, zero external crate dependencies, `#![forbid(unsafe_code)]`, zero byte transplantation.

## Reproduce

```sh
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-006-i3915-books-order-eval-and-pair-wave2/verify.py --double-build --self-test
PYTHONDONTWRITEBYTECODE=1 PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 python3 -B -m unittest -v tests/test_orderbook_i3915_books_order_eval_and_pair_wave2_115.py
```

Compiler flags:
- `stubs.rs`: `rustc --edition=2021 --crate-type=rlib -C opt-level=3 -C overflow-checks=yes -C embed-bitcode=no`
- `main.rs`: `rustc --edition=2021 --crate-type=bin -C opt-level=3 -C overflow-checks=yes -C relocation-model=pie -C codegen-units=1 --emit=obj`

## Evidence & Results

- **Matched FDEs**: `3` strictly disjoint, previously unmatched first-party `orderbook` FDEs (`+1,093` bytes total, zero overlap with `research/byte-windows.json`).
- **Byte equality**: `1,025 / 1,093` raw-equal bytes (`93.78%`), `20` compiler-emitted ELF relocation slots (`80` relocation bytes), **`1,013 / 1,013` non-relocation bytes equal (`0` non-relocation byte diffs)**, `0` relaxations.

| Window ID | Target FDE Range | Size (B) | Raw-Equal (B) | Non-Reloc Equal | Reloc Slots | Role / Provenance |
| --- | --- | ---: | ---: | ---: | ---: | --- |
| `node115-i3915-w2-orderbook-46deb90` | `0x46deb90..0x46decad` | 285 | 261 | 261 / 261 (0 diff) | 6 | `Books::pair_last_trade_px_lookup` (`l1/src/books.rs:14:16`) |
| `node115-i3915-w2-orderbook-556c5e0` | `0x556c5e0..0x556c774` | 404 | 382 | 376 / 376 (0 diff) | 7 | `Books::eval_perp_order_by_oid` (`l1/src/books.rs:14:16`, `+0x3ae0`) |
| `node115-i3915-w2-orderbook-556c780` | `0x556c780..0x556c914` | 404 | 382 | 376 / 376 (0 diff) | 7 | `Books::eval_spot_order_by_oid` (`l1/src/books.rs:14:16`, `+0x4650`) |

## Negative / Corruption Controls (`--self-test`)

1. **Non-relocation 1-bit flip** on `0x46deb90` (`ob_books_pair_285`) -> rejected (`relocation_qualified == False`).
2. **Shifted target VA (+1 byte)** on `0x556c5e0` (`ob_eval_perp_404`) -> rejected.
3. **Truncated relocation mask** (dropping first relocation) on `0x556c780` (`ob_eval_spot_404`) -> rejected.
4. **Perp/spot cross-match** (`ob_eval_perp_404` `+0x3ae0` vs `0x556c780` `+0x4650`) -> rejected.

## Limitations

- All 3 windows are relocation-qualified (20 compiler-emitted ELF relocation slots masked until independent relocation placement).
- No component gate flip is requested; `orderbook` `identity` remains `false`.
