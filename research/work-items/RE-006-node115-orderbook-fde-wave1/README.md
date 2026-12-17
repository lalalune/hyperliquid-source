# RE-006 Node #115 Orderbook FDE Rebuild — Wave 1 (`+15` FDEs / `+3,564 B`)

- **Component:** `orderbook` (GitHub Issue #3915, `RE-006`)
- **Target binary:** `artifacts/node/115/hl-node`
- **Target SHA-256:** `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Toolchain:** `rustc 1.95.0 (59807616e 2026-04-14)`, edition 2021, `-C opt-level=3 -C overflow-checks=yes -C codegen-units=256 -C relocation-model=pie`
- **Claim status:** Observation of exact relocation-qualified byte-for-byte matches across 15 complete `.eh_frame` `.text` FDEs (**3,564 B total, 3,422/3,564 B raw-equal, 0 non-relocation differences, `rebuild=True`**). No gate flips.

## Matched `#115` `.text` FDEs (15 Windows / 3,564 B)

1. **`Book::set_order_field_e8` (`0x58ec480`, `109 B`):** Looks up an order index in the book index map, bounds-checks the `0x110`-byte slab slot, verifies the slot is occupied (`tag != 2`), and writes the `u64` field at `+0xe8`.
2. **`OrderWire` serde `FieldVisitor` (`5 × 278 B = 1,390 B`):** `0x5171cc0`, `0x2869600`, `0x3bd0ff0` (`rmp_serde` tag `9`) and `0x28694e0`, `0x3bd1110` (`serde_json` tag `0`).
3. **`TwapWire` serde `FieldVisitor` (`5 × 247 B = 1,235 B`):** `0x5171440`, `0x2868b80`, `0x3bcff30` (`rmp_serde` tag `9`) and `0x2868c80`, `0x3bcfe30` (`serde_json` tag `0`).
4. **Asset metadata serde `FieldVisitor` (`2 × 236 B = 472 B`):** `0x2742440`, `0x3bcfc50` (`serde_json` tag `0`).
5. **Position/notional summary serde `FieldVisitor` (`2 × 179 B = 358 B`):** `0x2d14cc0`, `0x4460a80` (`serde_json` tag `0`).

## Reproduce & Verify

```sh
N=research/work-items/RE-006-node115-orderbook-fde-wave1
PYTHONDONTWRITEBYTECODE=1 python3 $N/census.py --verify --rebuild
(cd $N && sha256sum -c MANIFEST.sha256)
```
