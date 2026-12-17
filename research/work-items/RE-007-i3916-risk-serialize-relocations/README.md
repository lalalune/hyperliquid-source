# RE-007-i3916-risk-serialize-relocations

Independent zero-peeking relocation placement for Linux x86-64 **Hyperliquid `hl-node` #115**
(`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`) uncovered first-party
`risk` `Serialize::serialize` windows (Issue `#3916`).

Strictly disjoint from `research/work-items/RE-007-i3916-risk-relocations` (zero overlapping window IDs).

## Method (Zero Target-`.text` Peeking on `risk`)

1. Pure ELF `.dynsym` (`memcpy`) and `.rela.dyn` `.got` inversions from matched dependency windows.
2. Blind 4-byte-aligned `.rodata` relative jump-table scanning (`rodata_jtable`) and unique
   `authenticated_strings` `.rodata` literal matching (`rodata_auth_str_uniq`).
3. Strictly held-out non-`risk` (`component != "risk"`) CGU-banded witnesses for
   `alloc::raw_vec::RawVecInner::do_reserve_and_handle`, `serde_json::ser::format_escaped_str_contents`,
   and `rmp::encode::str::write_str`.

## Verified Results (#115)

- Eligible uncovered `risk` serialize windows scanned: **51**
- Upgraded `risk` windows: **49** (**17,581 B**)
- Newly 100% raw-equal `risk` windows: **18** (**8,928 B**)
- Relocations placed: **262 / 262** (**0 rejected**)
- Net raw-equal byte gain: **+923 B**
- Negative controls: `262/262` +8B shift,
  `9/9` +4B JT shift,
  `49/49` 1-bit flip,
  `49/49` reversibility verified.
- Cross-host deterministic across Ubuntu 24.04 (Python 3.12) and host Linux (Python 3.14).

## Reproduction

```bash
python3 research/work-items/RE-007-i3916-risk-serialize-relocations/rebuild.py --check
python3 -O -B -m unittest -v tests/test_risk_i3916_serialize_relocations_115.py
```
