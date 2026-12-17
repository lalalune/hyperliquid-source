# RE-006-i3915-orderbook-serialize-relocations

Relocation operands predicted from other parts of Linux x86-64 **Hyperliquid `hl-node` #115**
(`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`) uncovered first-party
`orderbook` `Serialize::serialize` windows (Issue `#3915`).

Strictly disjoint from `research/work-items/RE-006-i3915-orderbook-relocations-raw-equal` (zero overlapping window IDs).

## Method

1. Pure ELF `.dynsym` (`memcpy`) and `.rela.dyn` `.got` inversions from matched dependency windows.
2. Blind 4-byte-aligned `.rodata` relative jump-table scanning (`rodata_jtable`) and unique
   `authenticated_strings` `.rodata` literal matching (`rodata_auth_str_uniq`).
3. Strictly held-out non-`orderbook` (`component != "orderbook"`) CGU-banded witnesses for
   `alloc::raw_vec::RawVecInner::do_reserve_and_handle`, `serde_json::ser::format_escaped_str_contents`,
   and `rmp::encode::str::write_str`.

## Verified Results (#115)

- Eligible uncovered `orderbook` serialize windows scanned: **19**
- Upgraded `orderbook` windows: **19** (**10,337 B**)
- Newly 100% raw-equal `orderbook` windows: **3** (**999 B**)
- Relocations placed: **164 / 164** (**0 rejected**)
- Net raw-equal byte gain: **+574 B**
- Negative controls: `164/164` +8B shift,
  `11/11` +4B JT shift,
  `19/19` 1-bit flip,
  `19/19` reversibility verified.
- Cross-host deterministic across Ubuntu 24.04 (Python 3.12) and host Linux (Python 3.14).

## Reproduction

```bash
python3 research/work-items/RE-006-i3915-orderbook-serialize-relocations/rebuild.py --check
python3 -O -B -m unittest -v tests/test_orderbook_i3915_serialize_relocations_115.py
```

**Where the operand values come from.** They are read out of #115 itself: its relocation tables and `.rodata`, and the code of matched windows of other components.
The prediction is fixed before the window being checked is compared, but it is not independent of the target.
