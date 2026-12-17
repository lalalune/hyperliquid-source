# RE-004 · Open-order cap emulation 0x5495210, 0x5495680, 0x2a82220 · #3913

Target Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The node is never executed; `tools/x86_115.py` interprets the pinned ELF bytes offline.

## Claim (behavior evidence, no gate change by itself)

The three open-order cap FDEs (see [open-order-cap](../RE-004-node115-open-order-cap/README.md))
were so far compared only by bytes. They are now also **run** from entry to return:

- 46 cases per entry (138 runs): count row missing / 999 / 1000 / 1001 / 4999 / 5000 / 9999 / 10000 / 50000,
  the three actor kinds (object kind 1 with bypass and reject flags, kind 2, other with reduce flag and
  tag), the all-ones user and its one-byte neighbour, the eight flat-cap users and a one-byte neighbour,
  scaled volumes at 499,999,999 / 500,000,000 / u64::MAX, raw-only volume, one to three perp venues, a
  missing venue row, spot-only volume, no venues, and each of the four saturating sums (perp scaled and
  raw, spot scaled and raw) with its overflow report.
- Result: head word `0x800000000000001b` (pass) 54 times, `0x8000000000000018` (reject) 84 times; the three
  bodies agree with each other and with the independent expectation in `verify.py` on head word,
  lookup order (`count`, `perp0..n`, `spot`) and the number of overflow reports.
- The flat-cap predicate (slot 0x64e5ae8 -> 0x421a520) runs as target code, so the eight addresses are
  not restated by the harness. The 0x453b70 constant is checked to be `ff ff ff ff` plus 12 zero bytes.
- 69 one-byte code mutations (25 per body of 0x5495210 and 0x5495680, 19 for 0x2a82220: every
  branch, both threshold constants, the reciprocal multiplier and shifts, venue stride and map offset, the
  scaled/raw lane reads and the four overflow tests) each change some interpreted output.
- `src/node115-fees/tests/open_order_cap_emulation.rs` replays `cases.tsv` against
  `node115_fees::vlm::check_open_order_cap`: all 138 rows agree on head word and overflow count.

## Observations (from the interpretation)

- `scaled / 500_000_000` is the multiply by 0x44b82fa09b5a53 with shifts 8 and 11 (the `shr 8` first
  keeps the product in 64 bits): exact at 499,999,999 / 500,000,000 and at u64::MAX (limit 5000).
- With the count row present the count test is the second copy (0x54955c1 / 0x5495a31); the first copy
  (0x54952a2 / 0x5495712) runs only for a missing row, which reads as count 0.
- Cutting the bonus cap compare `cmp rdx,0xfa0` is not observable: only the `mov ecx,0xfa0` that
  `cmovb` selects matters, and that byte is the control used.

## Limits

- Count, perp-row and spot-row lookups (0x4ef4480, 0x2a8a770, 0x4716be0, 0x4716cc0) are hooks that check
  their arguments (map address, key bytes); the maps themselves are not interpreted. The lazy-default
  Once slow paths (slot 0x64df9f0) are not modeled; their words are fixed as complete.
  Interpreted: 203 of 245 instructions of each of the 0x5495210 / 0x5495680 bodies and 187 of 214 of
  0x2a82220 (the rest are the Once slow paths and the duplicated cold overflow tails).
- Names and the layout of the fixtures are inferred. No identity claim; no component gate changes.

## Reproduce

```
python3 research/work-items/RE-004-node115-open-order-cap-emulation-115/verify.py
cargo +1.95.0 test --offline --locked --manifest-path src/node115-fees/Cargo.toml --test open_order_cap_emulation
```
