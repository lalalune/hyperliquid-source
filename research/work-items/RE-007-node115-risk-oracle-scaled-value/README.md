# RE-007: does the node #115 oracle scaled-value helper rebuild from independent Rust?

- Component ID: `risk` (task RE-007, acceptance issue #3916)
- Target release and full SHA-256: Linux x86-64 `hl-node` #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit / reference commit: none; no upstream source was used
- Claim status: observation (bytes, offsets, constants); inference (names)
- Scope included: the complete FDE `0x4485840..0x448599f` (351 B)
- Scope excluded: callers, the ring search callee, units of both operands

## Reproduce

Linux x86-64, repository root, no network. The captured node is never run.

```
python3 research/work-items/RE-007-node115-risk-oracle-scaled-value/verify.py
python3 research/work-items/RE-007-node115-risk-oracle-scaled-value/verify.py --rebuild --report
python3 -m pytest -q tests/test_risk_oracle_scaled_value_115.py
```

`--rebuild` needs `rustc 1.95.0 (59807616e 2026-04-14)`; the recipe is one
unlinked PIE object (`records.json` `flags`). `comparison.txt` is the saved
output of the second command.

## Evidence

Addresses are virtual addresses in `.text`; the window is the complete
`.eh_frame` FDE. The function takes `(self, asset: u64)`:

1. `row = self.rows[asset % 10000]` with rows of 96 bytes at `self + 0x150`
   (length `+0x158`); the bounds-check `Location` `0x648ba20` is
   `l1/src/clearinghouse/oracle/oracle.rs:433:18`. It reads the signed 64-bit
   row field at `+0x20`.
2. It looks `asset` up in the two-representation map at `self + 0xf0`
   (B-tree with 8-byte keys and values, or a ring of 16-byte pairs searched
   by `0x45547e0`). A missing entry reads as 0.
3. It returns `(tag, product)` in `rax:rdx`: `tag = 1` when the row field is
   non-negative and the signed 64-bit product did not overflow.

No direct `e8`/`e9` caller was found; callers are unresolved.

## Implementation and comparison

Rust: `src/node115-risk-oracle-scaled-value/main.rs`, no dependencies,
`#![forbid(unsafe_code)]`.

| Window | Bytes | Raw-equal | Relocation-field bytes | Other differences |
|---|---:|---:|---:|---:|
| `0x4485840` `scaled_value` | 351 | 341 | 12 | 0 |

The three masked fields are the ring-search call, the `Location` and the
bounds-check panic GOT slot. Three negative controls are rejected.
Negative results kept: testing the sign after the multiply
(`checked_mul(..).filter(..)` and four similar forms) gives 351 to 379 bytes
with 10 or more non-relocation differences; only the early `return None`
before `checked_mul` matches.

## Results and limitations

`records.json` `summary`: 1 of 1 window relocation-qualified, 0 raw-equal,
351 target bytes, 341 raw-equal bytes, 0 non-relocation differences.

- What the value and the row factor mean is not established, so no price or
  size unit is claimed. The sign test may be an unsigned-to-signed conversion
  in the original; the bytes cannot distinguish that.
- `0x45547e0` is a separately registered `foundation` window.
- No gate is requested. `identity` for `risk` stays open.

Next question: `0x4486790` (343 B) uses the same row lookup and calls
`0x469b990` twice with a seven-pointer closure; what does that closure read?
