# RE-010-i3919-exchange-serialize-relocations

Independent zero-peeking relocation placement for Linux x86-64 **Hyperliquid `hl-node` #115**
(`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`) uncovered first-party
`exchange` `Serialize::serialize` windows (Issue `#3919`).

Strictly disjoint from `research/work-items/RE-010-i3919-exchange-remaining-relocations` (zero overlapping window IDs).

## Method (Zero Target-`.text` Peeking on `exchange`)

1. Pure ELF `.dynsym` (`memcpy`) and `.rela.dyn` `.got` inversions from matched dependency windows.
2. Blind 4-byte-aligned `.rodata` relative jump-table scanning (`rodata_jtable`) and unique
   `authenticated_strings` `.rodata` literal matching (`rodata_auth_str_uniq`).
3. Strictly held-out non-`exchange` (`component != "exchange"`) CGU-banded witnesses for
   `alloc::raw_vec::RawVecInner::do_reserve_and_handle`, `serde_json::ser::format_escaped_str_contents`,
   and `rmp::encode::str::write_str`.

## Verified Results (#115)

- Eligible uncovered `exchange` serialize windows scanned: **10**
- Upgraded `exchange` windows: **8** (**3,265 B**)
- Newly 100% raw-equal `exchange` windows: **3** (**1,569 B**)
- Relocations placed: **46 / 46** (**0 rejected**)
- Net raw-equal byte gain: **+163 B**
- Negative controls: `46/46` +8B shift,
  `1/1` +4B JT shift,
  `8/8` 1-bit flip,
  `8/8` reversibility verified.
- Cross-host deterministic across Ubuntu 24.04 (Python 3.12) and host Linux (Python 3.14).

## Reproduction

```bash
python3 research/work-items/RE-010-i3919-exchange-serialize-relocations/rebuild.py --check
python3 -O -B -m unittest -v tests/test_exchange_i3919_serialize_relocations_115.py
```
